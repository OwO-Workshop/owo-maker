//! Pillar 5 Micro-Approval Card store (`0700` dir, `0600` atomic JSON records) for trust-boundary
//! mutations such as overwriting frozen baseline CAD/ECAD sources or `~/.config/owo/maker.toml`.

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::ErrorKind;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use owo_cad_fs::{atomic_write_private, read_bounded_private};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::IpcError;
use crate::transport::{validate_path_hygiene, verify_private_dir};

/// Default lifetime of a staged Micro-Approval Card before it expires fail-closed (10 minutes).
pub const DEFAULT_APPROVAL_TTL_SECS: u64 = 600;

/// Maximum serialized byte size for a single approval card file (256 KiB).
const MAX_APPROVAL_CARD_BYTES: usize = 256 * 1024;
/// Advisory lockfile inside the approvals directory serializing single-use card resolution.
const APPROVAL_LOCK_FILENAME: &str = ".resolve.lock";

/// RAII exclusive `flock(LOCK_EX)` guard on the approvals lockfile.
struct ApprovalLockGuard(File);

impl Drop for ApprovalLockGuard {
    fn drop(&mut self) {
        // SAFETY: `self.0` is an open file descriptor owned by this guard.
        unsafe {
            libc::flock(self.0.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

/// Lifecycle status of a staged Pillar 5 Micro-Approval Card.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ApprovalStatus {
    /// Awaiting explicit 1-click human confirmation in `owo ui maker` or CLI.
    Pending,
    /// Approved by the human and executed once.
    Approved,
    /// Explicitly denied or canceled by the human (fail closed).
    Denied,
    /// Exceeded TTL without human confirmation (fail closed).
    Expired,
}

/// Human resolution decision for a pending Micro-Approval Card.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ApprovalDecision {
    /// Approve and execute the exact staged mutation once.
    Approve,
    /// Deny and permanently cancel the staged mutation.
    Deny,
}

/// Exact staged mutation captured inside a Micro-Approval Card.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ApprovalAction {
    /// Overwriting `~/.config/owo/maker.toml` with validated TOML content.
    OverwriteMakerConfig {
        /// Target `maker.toml` path.
        config_path: String,
        /// Pre-validated canonical TOML content ready for atomic write.
        proposed_toml: String,
    },
    /// Executing a mutating `owo_maker_*` tool call (or baseline CAD/ECAD overwrite).
    ToolWrite {
        /// Canonical `owo_maker_*` wire tool name.
        wire_tool: String,
        /// Underlying `owo-cad-mcp` tool name.
        internal_tool: String,
        /// Schema-validated JSON object arguments.
        arguments: Value,
        /// Human-readable reason why approval was required.
        reason: String,
    },
}

/// Pillar 5 Micro-Approval Card rendered in `owo ui maker` / `OwO Mux` `--surface maker`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MicroApprovalCard {
    /// CSPRNG 32-hex identifier for single-use resolution.
    pub approval_id: String,
    /// Canonical service name (`"maker"`).
    pub service: String,
    /// Canonical `owo_maker_*` wire tool that staged this card.
    pub wire_tool: String,
    /// Plain-English summary shown to the human on the card.
    pub summary: String,
    /// Target workspace or config paths affected by this mutation.
    pub target_paths: Vec<String>,
    /// Exact diff or parameter preview displayed before 1-click confirmation.
    pub diff_preview: String,
    /// Exact staged action to execute on human approval.
    pub action: ApprovalAction,
    /// Current lifecycle status.
    pub status: ApprovalStatus,
    /// Creation timestamp (UNIX seconds).
    pub created_at_unix: u64,
    /// Expiration timestamp (UNIX seconds).
    pub expires_at_unix: u64,
    /// Resolution timestamp (UNIX seconds), if resolved.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_at_unix: Option<u64>,
}

/// Persistent `0700`/`0600` Micro-Approval Card store.
#[derive(Debug, Clone)]
pub struct ApprovalStore {
    dir: PathBuf,
    ttl_secs: u64,
}

impl ApprovalStore {
    /// Creates a store rooted at `dir` with the default 600-second TTL.
    #[must_use]
    pub fn new(dir: PathBuf) -> Self {
        Self {
            dir,
            ttl_secs: DEFAULT_APPROVAL_TTL_SECS,
        }
    }

    /// Creates a store rooted at `dir` with an explicit `ttl_secs` (useful for tests).
    #[must_use]
    pub fn with_ttl(dir: PathBuf, ttl_secs: u64) -> Self {
        Self { dir, ttl_secs }
    }

    /// Stages a new `Pending` Micro-Approval Card atomically at `0600` inside `self.dir`.
    pub fn stage(
        &self,
        wire_tool: impl Into<String>,
        summary: impl Into<String>,
        target_paths: Vec<String>,
        diff_preview: impl Into<String>,
        action: ApprovalAction,
    ) -> Result<MicroApprovalCard, IpcError> {
        self.ensure_verified_dir()?;
        let now = unix_now_secs()?;
        let approval_id = generate_approval_id()?;
        let card = MicroApprovalCard {
            approval_id: approval_id.clone(),
            service: "maker".to_owned(),
            wire_tool: wire_tool.into(),
            summary: summary.into(),
            target_paths,
            diff_preview: diff_preview.into(),
            action,
            status: ApprovalStatus::Pending,
            created_at_unix: now,
            expires_at_unix: now.saturating_add(self.ttl_secs),
            resolved_at_unix: None,
        };
        self.persist_card(&card)?;
        Ok(card)
    }

    /// Reads one Micro-Approval Card by `approval_id`, updating `Expired` status in-view if past TTL.
    pub fn get(&self, approval_id: &str) -> Result<Option<MicroApprovalCard>, IpcError> {
        validate_approval_id(approval_id)?;
        match fs::symlink_metadata(&self.dir) {
            Ok(_) => verify_private_dir(&self.dir)?,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
            Err(source) => {
                return Err(IpcError::Io {
                    path: self.dir.clone(),
                    source,
                });
            }
        }
        let path = self.card_path(approval_id);
        match fs::symlink_metadata(&path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(IpcError::SymlinkRefused(path));
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
            Err(source) => return Err(IpcError::Io { path, source }),
        }
        let filename = format!("{approval_id}.json");
        let bytes = read_bounded_private(
            &self.dir,
            Path::new(&filename),
            MAX_APPROVAL_CARD_BYTES as u64,
        )
        .map_err(|err| IpcError::Approval(format!("failed reading approval card: {err}")))?;
        let mut card: MicroApprovalCard = serde_json::from_slice(&bytes)?;
        if card.approval_id != approval_id || card.service != "maker" {
            return Err(IpcError::Approval(format!(
                "approval card '{approval_id}' identity mismatch"
            )));
        }
        if card.status == ApprovalStatus::Pending && unix_now_secs()? >= card.expires_at_unix {
            card.status = ApprovalStatus::Expired;
        }
        Ok(Some(card))
    }

    /// Lists all Micro-Approval Cards stored in `self.dir`, sorted by creation time ascending.
    pub fn list(&self) -> Result<Vec<MicroApprovalCard>, IpcError> {
        match fs::symlink_metadata(&self.dir) {
            Ok(_) => verify_private_dir(&self.dir)?,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(source) => {
                return Err(IpcError::Io {
                    path: self.dir.clone(),
                    source,
                });
            }
        }
        let entries = fs::read_dir(&self.dir).map_err(|source| IpcError::Io {
            path: self.dir.clone(),
            source,
        })?;
        let mut cards = Vec::new();
        for entry_res in entries {
            let entry = entry_res.map_err(|source| IpcError::Io {
                path: self.dir.clone(),
                source,
            })?;
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            if let Some(stem) = path.file_stem().and_then(|s| s.to_str())
                && validate_approval_id(stem).is_ok()
                && let Some(card) = self.get(stem)?
            {
                cards.push(card);
            }
        }
        cards.sort_by_key(|c| (c.created_at_unix, c.approval_id.clone()));
        Ok(cards)
    }

    /// Atomically transitions a single-use `Pending` card to `Approved` or `Denied` under an
    /// exclusive advisory `flock(LOCK_EX)` lock so concurrent callers can never double-execute.
    ///
    /// Fails closed if the card does not exist, was already resolved, or has expired.
    pub fn resolve(
        &self,
        approval_id: &str,
        decision: ApprovalDecision,
    ) -> Result<MicroApprovalCard, IpcError> {
        validate_approval_id(approval_id)?;
        match fs::symlink_metadata(&self.dir) {
            Ok(_) => verify_private_dir(&self.dir)?,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return Err(IpcError::Approval(format!(
                    "approval card '{approval_id}' not found"
                )));
            }
            Err(source) => {
                return Err(IpcError::Io {
                    path: self.dir.clone(),
                    source,
                });
            }
        }

        let _lock = self.acquire_resolve_lock()?;

        let Some(mut card) = self.get(approval_id)? else {
            return Err(IpcError::Approval(format!(
                "approval card '{approval_id}' not found"
            )));
        };
        if card.status == ApprovalStatus::Expired {
            self.persist_card(&card)?;
            return Err(IpcError::Approval(format!(
                "approval card '{approval_id}' has expired and cannot be resolved"
            )));
        }
        if card.status != ApprovalStatus::Pending {
            return Err(IpcError::Approval(format!(
                "approval card '{approval_id}' is already resolved ({:?})",
                card.status
            )));
        }
        card.status = match decision {
            ApprovalDecision::Approve => ApprovalStatus::Approved,
            ApprovalDecision::Deny => ApprovalStatus::Denied,
        };
        card.resolved_at_unix = Some(unix_now_secs()?);
        self.persist_card(&card)?;
        Ok(card)
    }

    fn acquire_resolve_lock(&self) -> Result<ApprovalLockGuard, IpcError> {
        let lock_path = self.dir.join(APPROVAL_LOCK_FILENAME);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&lock_path)
            .map_err(|source| IpcError::Io {
                path: lock_path.clone(),
                source,
            })?;
        // SAFETY: `file` is a valid open file descriptor; `LOCK_EX` blocks until exclusive lock is held.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        if rc != 0 {
            return Err(IpcError::Io {
                path: lock_path,
                source: std::io::Error::last_os_error(),
            });
        }
        Ok(ApprovalLockGuard(file))
    }

    fn ensure_verified_dir(&self) -> Result<(), IpcError> {
        validate_path_hygiene(&self.dir, "approvals directory")?;
        match fs::symlink_metadata(&self.dir) {
            Ok(_) => verify_private_dir(&self.dir),
            Err(err) if err.kind() == ErrorKind::NotFound => {
                DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(&self.dir)
                    .map_err(|source| IpcError::Io {
                        path: self.dir.clone(),
                        source,
                    })?;
                verify_private_dir(&self.dir)
            }
            Err(source) => Err(IpcError::Io {
                path: self.dir.clone(),
                source,
            }),
        }
    }

    fn card_path(&self, approval_id: &str) -> PathBuf {
        self.dir.join(format!("{approval_id}.json"))
    }

    fn persist_card(&self, card: &MicroApprovalCard) -> Result<(), IpcError> {
        let encoded = serde_json::to_vec_pretty(card)?;
        let filename = format!("{}.json", card.approval_id);
        atomic_write_private(&self.dir, &filename, &encoded)
            .map_err(|err| IpcError::Approval(format!("failed persisting approval card: {err}")))?;
        Ok(())
    }
}

/// Validates that `approval_id` is strictly 32 lowercase hex characters (zero path traversal).
fn validate_approval_id(id: &str) -> Result<(), IpcError> {
    if id.len() != 32 || !id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(IpcError::Approval(format!(
            "invalid approval_id '{id}' (expected 32 lowercase hex chars)"
        )));
    }
    Ok(())
}

/// Generates a 128-bit CSPRNG hex approval identifier via `getrandom`.
fn generate_approval_id() -> Result<String, IpcError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|err| {
        IpcError::Approval(format!("CSPRNG failure generating approval_id: {err}"))
    })?;
    let mut out = String::with_capacity(32);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    Ok(out)
}

fn unix_now_secs() -> Result<u64, IpcError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| IpcError::Approval("system clock precedes UNIX_EPOCH".to_owned()))
}

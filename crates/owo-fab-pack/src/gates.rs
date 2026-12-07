//! Declarative `hardware/release-gates.toml` loader and Gate 1 `#22` hold enforcement.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{BlockingGateSummary, FabPackError, FabPackResult};

/// Supported schema version for `hardware/release-gates.toml`.
pub const RELEASE_GATES_SCHEMA_VERSION: u32 = 1;
/// Relative path from repository root to the canonical declarative release gates manifest.
pub const DEFAULT_RELEASE_GATES_RELPATH: &str = "hardware/release-gates.toml";
/// Maximum byte size accepted for `release-gates.toml` (`256 KiB`).
const MAX_GATES_FILE_BYTES: u64 = 256 * 1024;

/// Packaging release mode governing whether open blocking gates abort or stamp a prototype hold banner.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReleaseMode {
    /// Preliminary / EVT prototype spin: stamps verbatim hold banner into `FAB-NOTES.txt` and manifest.
    Prototype,
    /// Production manufacturing release (`--production-release`): aborts if any blocking gate is open.
    Production,
}

/// Current lifecycle status of a declarative hardware release gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GateStatus {
    /// Gate is unresolved; blocks `--production-release` when `blocks_production_release == true`.
    Open,
    /// Gate has been physically verified and closed.
    Closed,
}

/// One declarative gate entry in `hardware/release-gates.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseGate {
    /// Unique kebab-case gate identifier (e.g., `"gate-1-caliper-freeze"`).
    pub id: String,
    /// Tracking GitHub issue number (e.g., `22`).
    pub issue: u64,
    /// Short plain-English title of the gate.
    pub title: String,
    /// Current gate status (`open` or `closed`).
    pub status: GateStatus,
    /// Whether an `open` status aborts `--production-release`.
    pub blocks_production_release: bool,
    /// Verbatim hold banner stamped into prototype `FAB-NOTES.txt` while the gate is open.
    pub hold_banner: String,
}

/// Root document parsed from `hardware/release-gates.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseGatesConfig {
    /// Schema version (must equal [`RELEASE_GATES_SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// Ordered list of declarative release gates.
    #[serde(default)]
    pub gates: Vec<ReleaseGate>,
}

/// Machine-readable snapshot of evaluated release gates embedded in `release-manifest.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateSnapshot {
    /// Release mode requested for this packaging run (`prototype` or `production`).
    pub mode: ReleaseMode,
    /// Relative or display label of the gates file evaluated.
    pub gates_source: String,
    /// `true` when zero blocking gates are open.
    pub all_blocking_gates_closed: bool,
    /// Identifiers of every open gate with `blocks_production_release = true`.
    pub open_blocking_gate_ids: Vec<String>,
    /// Whether a verbatim hold banner was stamped into fabrication notes.
    pub hold_banner_applied: bool,
    /// Full snapshot of all declared gates at packaging time.
    pub gates: Vec<ReleaseGate>,
}

/// Outcome of evaluating `hardware/release-gates.toml` for a given [`ReleaseMode`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateEvaluation {
    /// Combined verbatim hold banner text to prepend to prototype `FAB-NOTES.txt`, if any.
    pub hold_banner: Option<String>,
    /// Complete snapshot serialized into `release-manifest.json`.
    pub snapshot: GateSnapshot,
}

/// Rejects empty, control-char, or `..` traversal paths before touching the filesystem (`PROG-064`).
pub(crate) fn validate_clean_path(path: &Path, label: &str) -> FabPackResult<()> {
    let raw = path.as_os_str().as_encoded_bytes();
    if raw.is_empty() {
        return Err(FabPackError::InvalidRequest {
            reason: format!("{label} must not be empty"),
        });
    }
    if raw.iter().any(|&b| b.is_ascii_control()) {
        return Err(FabPackError::InvalidRequest {
            reason: format!("{label} must not contain NUL or control characters"),
        });
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(FabPackError::InvalidRequest {
            reason: format!("{label} must not contain `..` traversal components"),
        });
    }
    Ok(())
}

/// Loads and validates a declarative `hardware/release-gates.toml` file fail-closed.
pub fn load_release_gates(path: &Path) -> FabPackResult<ReleaseGatesConfig> {
    validate_clean_path(path, "release gates path")?;
    let meta = fs::symlink_metadata(path).map_err(|source| FabPackError::Io {
        context: "inspect release-gates.toml",
        source,
    })?;
    if meta.file_type().is_symlink() {
        return Err(FabPackError::InvalidGatesConfig {
            path: path.to_path_buf(),
            reason: "release gates file must not be a symlink".to_owned(),
        });
    }
    if !meta.file_type().is_file() {
        return Err(FabPackError::InvalidGatesConfig {
            path: path.to_path_buf(),
            reason: "release gates path must be a regular file".to_owned(),
        });
    }
    let file = File::open(path).map_err(|source| FabPackError::Io {
        context: "open release-gates.toml",
        source,
    })?;
    let mut raw = String::new();
    // saturating_add - read one extra byte to detect files exceeding MAX_GATES_FILE_BYTES without overflow.
    file.take(MAX_GATES_FILE_BYTES.saturating_add(1))
        .read_to_string(&mut raw)
        .map_err(|source| FabPackError::Io {
            context: "read release-gates.toml",
            source,
        })?;
    if (raw.len() as u64) > MAX_GATES_FILE_BYTES {
        return Err(FabPackError::InvalidGatesConfig {
            path: path.to_path_buf(),
            reason: format!("file exceeds maximum size of {MAX_GATES_FILE_BYTES} bytes"),
        });
    }
    parse_release_gates_str(&raw, path)
}

/// Parses and validates a `release-gates.toml` string with schema and uniqueness checks.
pub fn parse_release_gates_str(toml_str: &str, path: &Path) -> FabPackResult<ReleaseGatesConfig> {
    let config: ReleaseGatesConfig =
        toml::from_str(toml_str).map_err(|err| FabPackError::InvalidGatesConfig {
            path: path.to_path_buf(),
            reason: format!("TOML parse error: {err}"),
        })?;

    if config.schema_version != RELEASE_GATES_SCHEMA_VERSION {
        return Err(FabPackError::InvalidGatesConfig {
            path: path.to_path_buf(),
            reason: format!(
                "unsupported schema_version {} (expected {})",
                config.schema_version, RELEASE_GATES_SCHEMA_VERSION
            ),
        });
    }

    let mut seen_ids = BTreeSet::new();
    for gate in &config.gates {
        if gate.id.trim().is_empty() {
            return Err(FabPackError::InvalidGatesConfig {
                path: path.to_path_buf(),
                reason: "gate `id` must not be empty".to_owned(),
            });
        }
        if !seen_ids.insert(gate.id.as_str()) {
            return Err(FabPackError::InvalidGatesConfig {
                path: path.to_path_buf(),
                reason: format!("duplicate gate id `{}`", gate.id),
            });
        }
        if gate.issue == 0 {
            return Err(FabPackError::InvalidGatesConfig {
                path: path.to_path_buf(),
                reason: format!("gate `{}` must reference a non-zero issue number", gate.id),
            });
        }
        if gate.title.trim().is_empty() {
            return Err(FabPackError::InvalidGatesConfig {
                path: path.to_path_buf(),
                reason: format!("gate `{}` title must not be empty", gate.id),
            });
        }
        if gate.blocks_production_release && gate.hold_banner.trim().is_empty() {
            return Err(FabPackError::InvalidGatesConfig {
                path: path.to_path_buf(),
                reason: format!(
                    "blocking gate `{}` must define a non-empty `hold_banner`",
                    gate.id
                ),
            });
        }
    }

    Ok(config)
}

/// Evaluates `config` under `mode`, aborting immediately with [`FabPackError::GateBlocked`] if
/// `mode == ReleaseMode::Production` while any blocking gate is open.
pub fn evaluate_release_gates(
    config: &ReleaseGatesConfig,
    mode: ReleaseMode,
    gates_source: impl Into<String>,
) -> FabPackResult<GateEvaluation> {
    let open_blocking: Vec<&ReleaseGate> = config
        .gates
        .iter()
        .filter(|g| g.status == GateStatus::Open && g.blocks_production_release)
        .collect();

    if mode == ReleaseMode::Production && !open_blocking.is_empty() {
        let summaries = open_blocking
            .iter()
            .map(|gate| BlockingGateSummary {
                id: gate.id.clone(),
                issue: gate.issue,
                title: gate.title.clone(),
            })
            .collect();
        return Err(FabPackError::GateBlocked { gates: summaries });
    }

    let hold_banner = if open_blocking.is_empty() {
        None
    } else {
        let combined = open_blocking
            .iter()
            .map(|g| g.hold_banner.trim_end())
            .collect::<Vec<_>>()
            .join("\n\n");
        Some(combined)
    };

    let open_blocking_gate_ids: Vec<String> = open_blocking.iter().map(|g| g.id.clone()).collect();
    let snapshot = GateSnapshot {
        mode,
        gates_source: gates_source.into(),
        all_blocking_gates_closed: open_blocking_gate_ids.is_empty(),
        open_blocking_gate_ids,
        hold_banner_applied: hold_banner.is_some(),
        gates: config.gates.clone(),
    };

    Ok(GateEvaluation {
        hold_banner,
        snapshot,
    })
}

/// Resolves the default release-gates path beneath `repo_root`, preferring
/// `<repo_root>/release-gates.toml` and falling back to `<repo_root>/hardware/release-gates.toml`.
pub fn default_gates_path(repo_root: &Path) -> PathBuf {
    let primary = repo_root.join("release-gates.toml");
    if primary.is_file() {
        primary
    } else {
        repo_root.join(DEFAULT_RELEASE_GATES_RELPATH)
    }
}

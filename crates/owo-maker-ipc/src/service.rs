//! Pillar 5 `owo_maker_*` Service RPC v1 implementation: canonical tool catalog,
//! live fail-closed `mcp-policy.toml` enforcement, and Micro-Approval Card staging.

use std::collections::VecDeque;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use owo_cad_mcp::{
    CadToolBackend, DispatchOutcome, ServerConfig, dispatch_tool_call, tool_definitions_json,
    validate_against_schema,
};
use owo_ctl::{MAX_EVENT_PAYLOAD_BYTES, MAX_STATE_PAYLOAD_BYTES, StatePublishParams, SummaryState};
use owo_fab_pack::{DfmCheckRequest, DfmMetrics, DfmProfile, ReleaseMode, run_dfm_check};
use owo_maker_config::{MakerConfig, MakerConfigError, load_from_path, save_to_path};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::approvals::{
    ApprovalAction, ApprovalBackend, ApprovalDecision, ApprovalStatus, ApprovalStore,
    MicroApprovalCard,
};
use crate::doctor::{BINARY_NAME, FreecadStatus, build_doctor_payload, probe_freecad};
use crate::error::IpcError;
use crate::gates::run_dfm_gates_report;
use crate::peer::PeerCredentials;
use crate::policy::{LoadedPolicy, PolicyTier, load_maker_policy};
use crate::rpc::{
    HealthResult, HealthStatus, PingResult, SERVICE_RPC_SEMVER, SERVICE_RPC_VERSION,
    ServiceDescribeResult, ServiceHandler, ServiceToolDef, ToolCallParams, ToolCallResult,
    ToolContent,
};
use crate::security::scan_json_for_secrets;

/// Canonical OwO service name for OwO Maker (`services.maker`).
pub const SERVICE_NAME: &str = "maker";

/// Canonical MCP wire tool prefix (`owo_maker_*`).
pub const WIRE_PREFIX: &str = "owo_maker_";

/// Stable error code when `mcp-policy.toml` resolves to `Off` (missing, invalid, or disabled).
pub const ERROR_CODE_POLICY_OFF: &str = "POLICY_OFF";

/// Stable error code when a profile allowlist/denylist blocks a tool.
pub const ERROR_CODE_POLICY_DENIED: &str = "POLICY_DENIED";

/// Stable error code when a mutating call is blocked under `read-only`.
pub const ERROR_CODE_READ_ONLY_MODE: &str = "READ_ONLY_MODE";

/// Stable error code when an unknown tool name is invoked.
pub const ERROR_CODE_UNKNOWN_TOOL: &str = "UNKNOWN_TOOL";

/// Stable error code when arguments fail schema validation.
pub const ERROR_CODE_INVALID_PARAMS: &str = "INVALID_PARAMS";

/// File extensions treated as frozen baseline CAD/ECAD sources requiring human approval before overwrite.
const FROZEN_BASELINE_EXTENSIONS: [&str; 5] =
    ["step", "stp", "kicad_pcb", "kicad_sch", "kicad_pro"];

/// Static mapping between canonical `maker.<action>` command names and `owo_maker_*` wire tool names.
pub const MAKER_COMMAND_MAPPINGS: [(&str, &str); 22] = [
    ("maker.version", "owo_maker_version"),
    ("maker.health", "owo_maker_health"),
    ("maker.doctor", "owo_maker_doctor"),
    ("maker.status", "owo_maker_status"),
    ("maker.mcad_build", "owo_maker_mcad_build"),
    ("maker.mcad_inspect", "owo_maker_mcad_inspect"),
    ("maker.mcad_clash", "owo_maker_mcad_clash"),
    ("maker.ecad_inspect", "owo_maker_ecad_inspect"),
    (
        "maker.ecad_test_connections",
        "owo_maker_ecad_test_connections",
    ),
    ("maker.ecad_check_drc", "owo_maker_ecad_check_drc"),
    ("maker.ecad_export", "owo_maker_ecad_export"),
    ("maker.ecad_route", "owo_maker_ecad_route"),
    ("maker.blender_verify", "owo_maker_blender_verify"),
    ("maker.blender_render", "owo_maker_blender_render"),
    ("maker.dfm_check", "owo_maker_dfm_check"),
    ("maker.dfm_gates", "owo_maker_dfm_gates"),
    ("maker.fab_pack_pcbway", "owo_maker_fab_pack_pcbway"),
    ("maker.fab_pack_bambu", "owo_maker_fab_pack_bambu"),
    ("maker.config_get", "owo_maker_config_get"),
    ("maker.config_propose", "owo_maker_config_propose"),
    ("maker.approvals_list", "owo_maker_approvals_list"),
    ("maker.runs_list", "owo_maker_runs_list"),
];

/// Static mapping between canonical `owo_maker_*` wire names and underlying `owo-cad-mcp` tool names.
const CAD_TOOL_MAPPINGS: [(&str, &str); 12] = [
    ("owo_maker_status", "cad_status"),
    ("owo_maker_ecad_inspect", "ecad_inspect"),
    ("owo_maker_ecad_test_connections", "ecad_test_connections"),
    ("owo_maker_ecad_route", "ecad_route"),
    ("owo_maker_ecad_check_drc", "ecad_check_drc"),
    ("owo_maker_ecad_export", "ecad_export"),
    ("owo_maker_mcad_build", "mcad_build"),
    ("owo_maker_mcad_inspect", "mcad_inspect"),
    ("owo_maker_blender_verify", "blender_verify"),
    ("owo_maker_blender_render", "blender_render"),
    ("owo_maker_fab_pack_pcbway", "fab_pack_pcbway"),
    ("owo_maker_fab_pack_bambu", "fab_pack_bambu"),
];

/// Runtime configuration for [`MakerService`].
#[derive(Debug, Clone)]
pub struct MakerServiceConfig {
    /// Workspace root for CAD/ECAD/MCAD/Blender/DFM operations.
    pub workspace_root: PathBuf,
    /// Path to `~/.config/owo/mcp-policy.toml` (re-evaluated fail-closed on every call).
    pub policy_path: PathBuf,
    /// Optional profile name (`--profile <name>`) resolved inside `mcp-policy.toml`.
    pub profile: Option<String>,
    /// Path to `~/.config/owo/maker.toml` for `owo_maker_config_get` / `owo_maker_config_propose`.
    pub maker_config_path: PathBuf,
    /// Private `0700` directory storing `0600` Micro-Approval Cards.
    pub approvals_dir: PathBuf,
    /// When `true`, clamps any permissive policy tier down to `read-only` (cannot elevate `Off`).
    pub force_read_only: bool,
    /// Advertised service version.
    pub service_version: String,
}

impl MakerServiceConfig {
    /// Creates a new configuration using the crate version.
    #[must_use]
    pub fn new(
        workspace_root: PathBuf,
        policy_path: PathBuf,
        maker_config_path: PathBuf,
        approvals_dir: PathBuf,
    ) -> Self {
        Self {
            workspace_root,
            policy_path,
            profile: None,
            maker_config_path,
            approvals_dir,
            force_read_only: false,
            service_version: env!("CARGO_PKG_VERSION").to_owned(),
        }
    }
}

/// Maximum number of recent MCAD/ECAD/DFM/render runs retained in memory for `owo ui maker`.
pub const MAX_RECENT_RUNS: usize = 32;

/// Recorded summary of a recent MCAD, ECAD, DFM, or Blender render run exposed via `owo_maker_runs_list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunRecord {
    /// Canonical `owo_maker_*` wire tool name.
    pub wire_tool: String,
    /// Domain category (`mcad`, `ecad`, `dfm`, `render`).
    pub category: String,
    /// Outcome status (`ok`, `error`, `pending_approval`).
    pub status: String,
    /// Concise plain-English summary for UI display.
    pub summary: String,
    /// UNIX timestamp in seconds when the run finished.
    pub timestamp_unix: u64,
}

/// Tracks currently executing long-running CAD/ECAD/Blender/DFM jobs so `update.readiness`,
/// `update.prepare`, and `state.publish` report live active jobs instead of interrupting builds.
#[derive(Debug, Default)]
pub struct ActiveJobs {
    active: Mutex<Vec<String>>,
    revision: Option<Arc<AtomicU64>>,
}

/// RAII guard registering one active job in [`ActiveJobs`]; removes the job on drop.
pub struct ActiveJobGuard {
    tracker: Arc<ActiveJobs>,
    label: String,
}

impl Drop for ActiveJobGuard {
    fn drop(&mut self) {
        let mut guard = self
            .tracker
            .active
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(pos) = guard.iter().position(|entry| entry == &self.label) {
            guard.remove(pos);
        }
        drop(guard);
        if let Some(ref rev) = self.tracker.revision {
            rev.fetch_add(1, Ordering::SeqCst);
        }
    }
}

impl ActiveJobs {
    /// Creates an empty active-job tracker.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn with_revision(revision: Arc<AtomicU64>) -> Self {
        Self {
            active: Mutex::new(Vec::new()),
            revision: Some(revision),
        }
    }

    /// Registers an active job and returns an RAII [`ActiveJobGuard`].
    #[must_use]
    pub fn begin(self: &Arc<Self>, label: impl Into<String>) -> ActiveJobGuard {
        let label = label.into();
        let mut guard = self
            .active
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.push(label.clone());
        drop(guard);
        if let Some(ref rev) = self.revision {
            rev.fetch_add(1, Ordering::SeqCst);
        }
        ActiveJobGuard {
            tracker: Arc::clone(self),
            label,
        }
    }

    /// Returns an atomic `(count, bounded_labels)` snapshot of currently active jobs.
    #[must_use]
    pub fn snapshot(&self) -> (usize, Vec<String>) {
        let guard = self
            .active
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        (guard.len(), guard.iter().take(8).cloned().collect())
    }

    /// Returns the number of currently active long-running jobs.
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.active
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len()
    }

    /// Returns `true` when at least one long-running job is currently executing.
    #[must_use]
    pub fn is_busy(&self) -> bool {
        self.active_count() > 0
    }

    /// Returns a bounded (`<= 128` byte) `busy_reason` describing active jobs, or `None` when idle.
    #[must_use]
    pub fn busy_reason(&self) -> Option<String> {
        let guard = self
            .active
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.is_empty() {
            return None;
        }
        let mut reason = if guard.len() == 1 {
            format!("running {}", guard[0])
        } else {
            format!("running {} (+{} more)", guard[0], guard.len() - 1)
        };
        if reason.len() > 128 {
            let mut end = 128;
            while end > 0 && !reason.is_char_boundary(end) {
                end -= 1;
            }
            reason.truncate(end);
        }
        Some(reason)
    }
}

/// Metadata-only run-state transition event emitted on `maker.run.state` (`<= 4_096` B, zero CAD blobs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MakerRunStateEvent {
    /// Canonical `owo_maker_*` wire tool name.
    pub wire_tool: String,
    /// Canonical `maker.<action>` command name.
    pub command: String,
    /// Domain category (`mcad`, `ecad`, `dfm`, `render`).
    pub category: String,
    /// Transition state (`running`, `ok`, `error`, `pending_approval`).
    pub state: String,
    /// Concise metadata-only summary (never raw CAD/STEP/GLB/KiCad blobs).
    pub summary: String,
    /// UNIX timestamp in seconds.
    pub timestamp_unix: u64,
}

impl MakerRunStateEvent {
    /// Serializes this event into a JSON object guaranteed to be strictly `<= 4_096` bytes.
    #[must_use]
    pub fn to_bounded_payload(&self) -> Map<String, Value> {
        let mut summary = self.summary.clone();
        if summary.len() > 512 {
            let mut end = 512;
            while end > 0 && !summary.is_char_boundary(end) {
                end -= 1;
            }
            summary.truncate(end);
        }
        let mut map = Map::new();
        map.insert(
            "wire_tool".to_owned(),
            Value::String(self.wire_tool.clone()),
        );
        map.insert("command".to_owned(), Value::String(self.command.clone()));
        map.insert("category".to_owned(), Value::String(self.category.clone()));
        map.insert("state".to_owned(), Value::String(self.state.clone()));
        map.insert("summary".to_owned(), Value::String(summary));
        map.insert(
            "timestamp_unix".to_owned(),
            Value::from(self.timestamp_unix),
        );
        if let Ok(encoded) = serde_json::to_vec(&map)
            && encoded.len() > MAX_EVENT_PAYLOAD_BYTES
        {
            map.insert(
                "summary".to_owned(),
                Value::String("summary truncated to enforce 4 KiB event cap".to_owned()),
            );
        }
        map
    }
}

/// Metadata-only print-handoff readiness published to `owod` `StateTable` for `OwO Print`,
/// `OwO Mux`, and `OwO Terminal` when a Bambu `.3mf` or STEP fab-pack finishes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrintHandoffMetadata {
    /// Whether a fab-pack artifact is ready for downstream handoff.
    pub ready: bool,
    /// Handoff kind (`"bambu"` or `"pcbway"`).
    pub kind: String,
    /// Optional generated Bambu `.3mf` plate path.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_3mf: Option<String>,
    /// Optional generated `.step` path.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_step: Option<String>,
    /// Optional fab-pack output directory.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_dir: Option<String>,
    /// Optional printer/process profile or preset (e.g. `"bambu_p1s"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    /// Optional target part/project name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_name: Option<String>,
    /// Optional revision label.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revision: Option<String>,
    /// UNIX timestamp in seconds when the fab-pack completed.
    pub updated_at_unix: u64,
}

/// Bounded (`<= 4_096` B), metadata-only live `StateTable` snapshot for `service_id = "maker"`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MakerLiveStateSnapshot {
    /// Canonical 6-state `owod` summary badge (`idle`, `working`, `happy`, `alert`, `sleeping`).
    pub summary_state: SummaryState,
    /// Metadata-only JSON payload (`<= 4_096` B, `RULE-036` scanned).
    pub payload: Map<String, Value>,
}

impl MakerLiveStateSnapshot {
    /// Converts this snapshot into wire `state.publish` parameters (`service_id = "maker"`, `key = "status"`).
    #[must_use]
    pub fn to_state_publish_params(&self) -> StatePublishParams {
        StatePublishParams {
            service_id: SERVICE_NAME.to_owned(),
            key: "status".to_owned(),
            summary_state: Some(self.summary_state),
            payload: self.payload.clone(),
        }
    }
}

#[derive(Debug, Clone)]
struct CachedBrokeredConfig {
    config: MakerConfig,
    blake3: String,
    generation: u64,
}

/// Callback sink receiving metadata-only [`MakerRunStateEvent`] transitions.
pub type RunEventSink = Arc<dyn Fn(MakerRunStateEvent) + Send + Sync>;

/// Core Pillar 5 OwO Maker service implementing Service RPC v1 and standalone MCP dispatch.
pub struct MakerService<B: CadToolBackend> {
    backend: B,
    config: MakerServiceConfig,
    approvals: ApprovalStore,
    unified_approvals: Mutex<Option<Arc<dyn ApprovalBackend>>>,
    brokered_config: Mutex<Option<CachedBrokeredConfig>>,
    brokered_config_error: Mutex<Option<String>>,
    latest_print_handoff: Mutex<Option<PrintHandoffMetadata>>,
    recent_runs: Mutex<VecDeque<RunRecord>>,
    state_revision: Arc<AtomicU64>,
    active_jobs: Arc<ActiveJobs>,
    run_event_sink: Mutex<Option<RunEventSink>>,
    negotiated_protocol_semver: Mutex<Option<String>>,
    freecad_probe: Arc<dyn Fn() -> FreecadStatus + Send + Sync>,
    started_at: Instant,
}

impl<B: CadToolBackend> MakerService<B> {
    /// Creates a new [`MakerService`] backed by `backend` and `config`.
    #[must_use]
    pub fn new(backend: B, config: MakerServiceConfig) -> Self {
        let approvals = ApprovalStore::new(config.approvals_dir.clone());
        Self::with_approvals(backend, config, approvals)
    }

    /// Creates a [`MakerService`] with a custom [`ApprovalStore`] (e.g. custom TTL in tests).
    #[must_use]
    pub fn with_approvals(
        backend: B,
        config: MakerServiceConfig,
        approvals: ApprovalStore,
    ) -> Self {
        let state_revision = Arc::new(AtomicU64::new(1));
        let active_jobs = Arc::new(ActiveJobs::with_revision(Arc::clone(&state_revision)));
        Self {
            backend,
            config,
            approvals,
            unified_approvals: Mutex::new(None),
            brokered_config: Mutex::new(None),
            brokered_config_error: Mutex::new(None),
            latest_print_handoff: Mutex::new(None),
            recent_runs: Mutex::new(VecDeque::new()),
            state_revision,
            active_jobs,
            run_event_sink: Mutex::new(None),
            negotiated_protocol_semver: Mutex::new(None),
            freecad_probe: Arc::new(probe_freecad),
            started_at: Instant::now(),
        }
    }

    /// Replaces the FreeCAD probe function (useful for deterministic doctor tests).
    #[must_use]
    pub fn with_freecad_probe<F>(mut self, probe: F) -> Self
    where
        F: Fn() -> FreecadStatus + Send + Sync + 'static,
    {
        self.freecad_probe = Arc::new(probe);
        self
    }

    /// Attaches an optional metadata-only event sink for `maker.run.state` transitions.
    pub fn set_run_event_sink(&self, sink: Option<RunEventSink>) {
        let mut guard = self
            .run_event_sink
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = sink;
    }

    /// Records or clears the active `owo-ctl` SemVer 2.0.0 version negotiated with `owod`.
    pub fn set_negotiated_protocol_semver(&self, semver: Option<String>) {
        let mut guard = self
            .negotiated_protocol_semver
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = semver;
    }

    /// Returns the active negotiated `owo-ctl` SemVer string when connected to `owod`, if any.
    #[must_use]
    pub fn negotiated_protocol_semver(&self) -> Option<String> {
        self.negotiated_protocol_semver
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Installs or clears the unified `owod` approval store backend.
    ///
    /// When `Some`, `MakerService` stages, lists, and resolves Micro-Approval Cards through the
    /// unified backend; when `None` (Pillar 1 standalone), it falls back automatically to the
    /// local `0700`/`0600` `ApprovalStore`.
    pub fn set_unified_approval_backend(&self, backend: Option<Arc<dyn ApprovalBackend>>) {
        let mut guard = self
            .unified_approvals
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = backend;
        drop(guard);
        self.bump_state_revision();
    }

    /// Returns the active approval backend identifier (`"owod"` when unified, `"local"` standalone).
    #[must_use]
    pub fn active_approval_backend_name(&self) -> &'static str {
        let guard = self
            .unified_approvals
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.as_ref().map_or("local", |b| b.backend_name())
    }

    /// Validates and applies a brokered `maker.toml` payload received from `owod` `config.get`.
    ///
    /// Enforces `(file, blake3)` echo suppression and fail-closed `ADR-0014` validation
    /// (`local_only = true`, `dfm.allow_cloud_upload = false`) through [`MakerConfig::from_toml`]
    /// and [`MakerConfig::validate`]. On failure, logs the error, marks alert state, and preserves
    /// the last known good validated config without panicking (`RULE-025`).
    ///
    /// Returns `Ok(true)` if a new config digest was applied, `Ok(false)` if echo-suppressed.
    pub fn apply_brokered_config(
        &self,
        config_map: &Map<String, Value>,
        blake3: &str,
        generation: u64,
    ) -> Result<bool, String> {
        {
            let cached = self
                .brokered_config
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let err_slot = self
                .brokered_config_error
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if err_slot.is_none()
                && cached.as_ref().is_some_and(|c| {
                    (c.blake3 == blake3 && c.generation == generation)
                        || (generation > 0 && c.generation > generation)
                })
            {
                return Ok(false);
            }
        }

        let validated = if config_map.is_empty() && generation == 0 {
            MakerConfig::default()
        } else {
            let rendered = toml::to_string(&Value::Object(config_map.clone())).map_err(|err| {
                let msg = format!("brokered maker.toml serialization failed: {err}");
                self.record_brokered_config_error(msg.clone());
                msg
            })?;
            match MakerConfig::from_toml(&rendered) {
                Ok(cfg) => cfg,
                Err(err) => {
                    let msg = format!("brokered maker.toml failed fail-closed validation: {err}");
                    self.record_brokered_config_error(msg.clone());
                    return Err(msg);
                }
            }
        };

        {
            let mut cached = self
                .brokered_config
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *cached = Some(CachedBrokeredConfig {
                config: validated,
                blake3: blake3.to_owned(),
                generation,
            });
        }
        {
            let mut err_slot = self
                .brokered_config_error
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *err_slot = None;
        }
        self.bump_state_revision();
        Ok(true)
    }

    /// Records a brokered config sync error (keeping LKG config untouched and publishing `alert`).
    pub fn record_brokered_config_error(&self, reason: String) {
        let bounded = truncate_str(&reason, 256);
        let _ = writeln!(std::io::stderr(), "owo-maker config sync error: {bounded}");
        let mut err_slot = self
            .brokered_config_error
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *err_slot = Some(bounded);
        drop(err_slot);
        self.bump_state_revision();
    }

    /// Clears cached brokered config on `owod.sock` disconnect so Pillar 1 local disk fallback
    /// immediately resumes.
    pub fn clear_brokered_config(&self) {
        {
            let mut cached = self
                .brokered_config
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *cached = None;
        }
        {
            let mut err_slot = self
                .brokered_config_error
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *err_slot = None;
        }
        self.bump_state_revision();
    }

    /// Returns `true` when a validated brokered config from `owod` is currently cached.
    #[must_use]
    pub fn has_brokered_config(&self) -> bool {
        self.brokered_config
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_some()
    }

    /// Returns `true` when a brokered config sync error (`alert` state) is currently active.
    #[must_use]
    pub fn has_brokered_config_error(&self) -> bool {
        self.brokered_config_error
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_some()
    }

    /// Returns `true` iff `blake3` matches the currently cached brokered config with no active error.
    #[must_use]
    pub fn matches_clean_brokered_config_hash(&self, blake3: &str) -> bool {
        let cached = self
            .brokered_config
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let err_slot = self
            .brokered_config_error
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        err_slot.is_none() && cached.as_ref().is_some_and(|c| c.blake3 == blake3)
    }

    /// Returns the monotonic live state revision counter bumped on job, run, approval, or config changes.
    #[must_use]
    pub fn state_revision(&self) -> u64 {
        self.state_revision.load(Ordering::SeqCst)
    }

    /// Bumps the live state revision counter so `ctl_daemon` publishes a coalesced `state.publish`.
    pub fn bump_state_revision(&self) {
        self.state_revision.fetch_add(1, Ordering::SeqCst);
    }

    /// Returns the most recent print-handoff metadata (if a Bambu/PCBWay fab-pack succeeded).
    #[must_use]
    pub fn latest_print_handoff(&self) -> Option<PrintHandoffMetadata> {
        self.latest_print_handoff
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Builds a bounded (`<= 4_096` B), `RULE-036`-scanned live `StateTable` snapshot for `owod`.
    #[must_use]
    pub fn build_live_state_snapshot(&self, sleeping: bool) -> MakerLiveStateSnapshot {
        let policy = self.effective_policy();
        let pending_approvals = self
            .list_approvals()
            .map(|cards| {
                cards
                    .iter()
                    .filter(|c| c.status == ApprovalStatus::Pending)
                    .count()
            })
            .unwrap_or(0);
        let (active_count, active_labels) = self.active_jobs.snapshot();
        let latest_run = self
            .recent_runs
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .front()
            .cloned();
        let handoff = self.latest_print_handoff();
        let (config_source, config_generation) = {
            let cached = self
                .brokered_config
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            match cached.as_ref() {
                Some(c) => ("owod", Some(c.generation)),
                None => ("local", None),
            }
        };
        let config_error = self
            .brokered_config_error
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();

        let summary_state = if sleeping {
            SummaryState::Sleeping
        } else if active_count > 0 {
            SummaryState::Working
        } else if policy.tier == PolicyTier::Off
            || config_error.is_some()
            || pending_approvals > 0
            || latest_run.as_ref().is_some_and(|r| r.status == "error")
        {
            SummaryState::Alert
        } else if latest_run.as_ref().is_some_and(|r| r.status == "ok") {
            SummaryState::Happy
        } else {
            SummaryState::Idle
        };

        let mut payload = Map::new();
        payload.insert(
            "summary_state".to_owned(),
            Value::String(summary_state_str(summary_state).to_owned()),
        );
        payload.insert(
            "policy_tier".to_owned(),
            Value::String(policy.tier.as_str().to_owned()),
        );
        payload.insert(
            "approval_backend".to_owned(),
            Value::String(self.active_approval_backend_name().to_owned()),
        );
        payload.insert(
            "pending_approvals".to_owned(),
            Value::from(pending_approvals as u64),
        );
        payload.insert(
            "active_jobs".to_owned(),
            json!({
                "count": active_count,
                "jobs": active_labels,
            }),
        );

        let mut cfg_sync = Map::new();
        cfg_sync.insert("source".to_owned(), Value::String(config_source.to_owned()));
        cfg_sync.insert("valid".to_owned(), Value::Bool(config_error.is_none()));
        if let Some(gen_val) = config_generation {
            cfg_sync.insert("generation".to_owned(), Value::from(gen_val));
        }
        if let Some(ref err_msg) = config_error {
            cfg_sync.insert(
                "error".to_owned(),
                Value::String(truncate_str(err_msg, 180)),
            );
        }
        payload.insert("config_sync".to_owned(), Value::Object(cfg_sync));

        if let Some(ref run) = latest_run {
            let run_val = json!({
                "wire_tool": run.wire_tool,
                "category": run.category,
                "status": run.status,
                "summary": truncate_str(&run.summary, 256),
                "timestamp_unix": run.timestamp_unix,
            });
            if scan_json_for_secrets(&run_val).is_ok() {
                payload.insert("latest_run".to_owned(), run_val);
            }
        }

        if let Some(ref ph) = handoff
            && let Ok(ph_val) = serde_json::to_value(ph)
            && scan_json_for_secrets(&ph_val).is_ok()
        {
            payload.insert("print_handoff".to_owned(), ph_val);
        }

        // Enforce strict <= 4_096 B cap and RULE-036 hygiene fail-closed.
        if serde_json::to_vec(&payload)
            .map(|b| b.len() > MAX_STATE_PAYLOAD_BYTES)
            .unwrap_or(true)
        {
            payload.remove("latest_run");
        }
        if serde_json::to_vec(&payload)
            .map(|b| b.len() > MAX_STATE_PAYLOAD_BYTES)
            .unwrap_or(true)
        {
            payload.remove("print_handoff");
        }
        if scan_json_for_secrets(&Value::Object(payload.clone())).is_err() {
            let mut safe = Map::new();
            safe.insert(
                "summary_state".to_owned(),
                Value::String(summary_state_str(summary_state).to_owned()),
            );
            safe.insert(
                "policy_tier".to_owned(),
                Value::String(policy.tier.as_str().to_owned()),
            );
            safe.insert(
                "pending_approvals".to_owned(),
                Value::from(pending_approvals as u64),
            );
            payload = safe;
        }

        MakerLiveStateSnapshot {
            summary_state,
            payload,
        }
    }

    fn effective_maker_config(&self) -> Result<(MakerConfig, bool), MakerConfigError> {
        {
            let cached = self
                .brokered_config
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(ref entry) = *cached {
                return Ok((entry.config.clone(), entry.generation > 0));
            }
        }
        match load_from_path(&self.config.maker_config_path) {
            Ok(cfg) => Ok((cfg, true)),
            Err(MakerConfigError::NotFound { .. }) => Ok((MakerConfig::default(), false)),
            Err(err) => Err(err),
        }
    }

    fn stage_approval(
        &self,
        wire_tool: &str,
        summary: &str,
        target_paths: Vec<String>,
        diff_preview: &str,
        action: ApprovalAction,
    ) -> Result<MicroApprovalCard, IpcError> {
        let unified = self
            .unified_approvals
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        let card = match unified {
            Some(backend) => {
                backend.stage(wire_tool, summary, target_paths, diff_preview, action)?
            }
            None => self
                .approvals
                .stage(wire_tool, summary, target_paths, diff_preview, action)?,
        };
        self.bump_state_revision();
        Ok(card)
    }

    fn list_approvals(&self) -> Result<Vec<MicroApprovalCard>, IpcError> {
        let unified = self
            .unified_approvals
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        match unified {
            Some(backend) => backend.list(),
            None => self.approvals.list(),
        }
    }

    fn resolve_approval_card(
        &self,
        approval_id: &str,
        decision: ApprovalDecision,
    ) -> Result<MicroApprovalCard, IpcError> {
        let unified = self
            .unified_approvals
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        let card = match unified {
            Some(backend) => backend.resolve(approval_id, decision)?,
            None => self.approvals.resolve(approval_id, decision)?,
        };
        self.bump_state_revision();
        Ok(card)
    }

    fn maybe_record_print_handoff(&self, wire_name: &str, arguments: &Value, payload: &Value) {
        if let Some(meta) = extract_print_handoff(wire_name, arguments, payload) {
            let mut guard = self
                .latest_print_handoff
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *guard = Some(meta);
            drop(guard);
            self.bump_state_revision();
        }
    }

    /// Returns a shared handle to the active long-running jobs tracker.
    #[must_use]
    pub fn active_jobs(&self) -> Arc<ActiveJobs> {
        Arc::clone(&self.active_jobs)
    }

    /// Returns the service uptime in seconds.
    #[must_use]
    pub fn uptime_secs(&self) -> u64 {
        self.started_at.elapsed().as_secs()
    }

    /// Returns a reference to the backing Micro-Approval Card store.
    #[must_use]
    pub fn approvals(&self) -> &ApprovalStore {
        &self.approvals
    }

    /// Returns a reference to the service configuration.
    #[must_use]
    pub fn config(&self) -> &MakerServiceConfig {
        &self.config
    }

    /// Loads `mcp-policy.toml` fail-closed and applies any `--read-only` clamp.
    #[must_use]
    pub fn effective_policy(&self) -> LoadedPolicy {
        let mut policy =
            load_maker_policy(&self.config.policy_path, self.config.profile.as_deref());
        if self.config.force_read_only && policy.tier != PolicyTier::Off {
            policy.tier = PolicyTier::ReadOnly;
        }
        policy
    }

    /// Returns the list of `owo_maker_*` tools currently exposed under the active policy.
    #[must_use]
    pub fn list_tools(&self) -> Vec<ServiceToolDef> {
        let policy = self.effective_policy();
        if policy.tier == PolicyTier::Off {
            return Vec::new();
        }
        let read_only = policy.tier == PolicyTier::ReadOnly;
        all_service_tool_defs(read_only)
            .into_iter()
            .filter(|def| policy.is_tool_permitted(&def.name))
            .filter(|def| !read_only || def.read_only || def.name == "owo_maker_ecad_check_drc")
            .collect()
    }

    /// Executes a `tools/call` invocation under fail-closed policy enforcement and approval staging.
    pub fn invoke_tool(&self, wire_name: &str, arguments: &Value) -> ToolCallResult {
        self.invoke_tool_inner(wire_name, arguments, false)
    }

    /// Executes a `tools/call` invocation where a single-use Pillar 5 `approval_token` was already
    /// verified and consumed by the `owo-ctl/v1` transport layer. Still enforces `PolicyTier::Off`,
    /// `PolicyTier::ReadOnly`, profile allow/deny lists, and schema validation fail-closed.
    pub fn invoke_tool_with_consumed_approval(
        &self,
        wire_name: &str,
        arguments: &Value,
    ) -> ToolCallResult {
        self.invoke_tool_inner(wire_name, arguments, true)
    }

    fn invoke_tool_inner(
        &self,
        raw_wire_name: &str,
        arguments: &Value,
        approval_verified: bool,
    ) -> ToolCallResult {
        let wire_name = normalize_wire_tool_alias(raw_wire_name);
        let policy = self.effective_policy();
        if policy.tier == PolicyTier::Off {
            let reason = policy
                .fail_closed_reason
                .as_deref()
                .unwrap_or("services.maker is disabled (mode = off)");
            return domain_error_result(
                ERROR_CODE_POLICY_OFF,
                format!("owo_maker MCP is disabled fail-closed: {reason}"),
            );
        }

        if !is_known_wire_tool(wire_name) {
            return domain_error_result(
                ERROR_CODE_UNKNOWN_TOOL,
                format!("unknown OwO Maker tool '{raw_wire_name}'"),
            );
        }

        if !policy.is_tool_permitted(wire_name) {
            return domain_error_result(
                ERROR_CODE_POLICY_DENIED,
                format!("tool '{wire_name}' is blocked by active mcp-policy.toml profile rules"),
            );
        }

        if !arguments.is_object() {
            return domain_error_result(
                ERROR_CODE_INVALID_PARAMS,
                format!("tool '{wire_name}' arguments must be a JSON object"),
            );
        }

        match wire_name {
            "owo_maker_version" => self.handle_version(arguments),
            "owo_maker_health" => self.handle_health_tool(arguments),
            "owo_maker_doctor" => self.handle_doctor(arguments),
            "owo_maker_dfm_gates" => self.handle_dfm_gates(arguments),
            "owo_maker_mcad_clash" => self.handle_mcad_clash(arguments),
            "owo_maker_config_get" => self.handle_config_get(arguments),
            "owo_maker_config_propose" => {
                self.handle_config_propose(arguments, policy.tier, approval_verified)
            }
            "owo_maker_approvals_list" => self.handle_approvals_list(arguments),
            "owo_maker_dfm_check" => self.handle_dfm_check(arguments),
            "owo_maker_runs_list" => self.handle_runs_list(arguments),
            _ => self.handle_cad_tool(wire_name, arguments, policy.tier, approval_verified),
        }
    }

    /// Human-confirmed resolution of a staged Micro-Approval Card (`owo ui maker` or CLI).
    ///
    /// On [`ApprovalDecision::Approve`], re-verifies that policy is not `Off`, verifies the staged
    /// target matches this service's configured paths, atomically marks the card approved under
    /// exclusive lock, and executes the exact staged mutation once. On [`ApprovalDecision::Deny`],
    /// marks the card denied without mutating workspace or config files.
    pub fn resolve_approval(
        &self,
        approval_id: &str,
        decision: ApprovalDecision,
    ) -> Result<Value, IpcError> {
        if decision == ApprovalDecision::Approve {
            let policy = self.effective_policy();
            if policy.tier == PolicyTier::Off {
                return Err(IpcError::Approval(
                    "cannot apply approval card while mcp-policy.toml resolves to Off".to_owned(),
                ));
            }
        }
        let card = self.resolve_approval_card(approval_id, decision)?;
        if decision == ApprovalDecision::Deny {
            return Ok(json!({
                "status": "denied",
                "approval_id": card.approval_id,
                "card": card,
            }));
        }

        match &card.action {
            ApprovalAction::OverwriteMakerConfig {
                config_path,
                proposed_toml,
            } => {
                if Path::new(config_path) != self.config.maker_config_path {
                    return Err(IpcError::Approval(format!(
                        "staged config_path '{config_path}' does not match active maker.toml path"
                    )));
                }
                let parsed = MakerConfig::from_toml(proposed_toml).map_err(|err| {
                    IpcError::Approval(format!("staged maker.toml failed re-validation: {err}"))
                })?;
                let saved =
                    save_to_path(&self.config.maker_config_path, &parsed).map_err(|err| {
                        IpcError::Approval(format!("failed committing approved maker.toml: {err}"))
                    })?;
                Ok(json!({
                    "status": "approved_and_applied",
                    "approval_id": card.approval_id,
                    "config_path": saved.display().to_string(),
                    "card": card,
                }))
            }
            ApprovalAction::ToolWrite {
                wire_tool,
                internal_tool,
                arguments,
                ..
            } => {
                if wire_to_internal_tool(wire_tool) != Some(internal_tool.as_str()) {
                    return Err(IpcError::Approval(format!(
                        "staged tool mapping mismatch: '{wire_tool}' -> '{internal_tool}'"
                    )));
                }
                let _job = is_long_running_tool(wire_tool).then(|| {
                    let label = wire_to_command_name(wire_tool).unwrap_or(wire_tool);
                    self.active_jobs.begin(label)
                });
                let server_cfg = ServerConfig::new(self.config.workspace_root.clone(), false);
                match dispatch_tool_call(&self.backend, &server_cfg, internal_tool, arguments) {
                    DispatchOutcome::Success(payload) => {
                        self.maybe_record_print_handoff(wire_tool, arguments, &payload);
                        self.record_run(
                            wire_tool,
                            "ok",
                            format!("{wire_tool} approved and applied"),
                        );
                        Ok(json!({
                            "status": "approved_and_applied",
                            "approval_id": card.approval_id,
                            "result": payload,
                            "card": card,
                        }))
                    }
                    DispatchOutcome::DomainError(err) => {
                        self.record_run(
                            wire_tool,
                            "error",
                            format!("{}: {}", err.error_code, err.message),
                        );
                        Err(IpcError::Approval(format!(
                            "approved tool '{internal_tool}' failed ({}): {}",
                            err.error_code, err.message
                        )))
                    }
                    DispatchOutcome::InvalidParams(msg) => {
                        self.record_run(wire_tool, "error", format!("invalid params: {msg}"));
                        Err(IpcError::Approval(format!(
                            "approved tool '{internal_tool}' invalid params: {msg}"
                        )))
                    }
                }
            }
        }
    }

    fn handle_version(&self, arguments: &Value) -> ToolCallResult {
        if let Err(err) = validate_against_schema(arguments, &empty_object_schema()) {
            return domain_error_result(ERROR_CODE_INVALID_PARAMS, err);
        }
        ok_json_result(json!({
            "binary": BINARY_NAME,
            "service": SERVICE_NAME,
            "version": self.config.service_version,
            "local_only": true,
        }))
    }

    fn handle_health_tool(&self, arguments: &Value) -> ToolCallResult {
        if let Err(err) = validate_against_schema(arguments, &empty_object_schema()) {
            return domain_error_result(ERROR_CODE_INVALID_PARAMS, err);
        }
        let health = self.build_health_result();
        match serde_json::to_value(&health) {
            Ok(val) => ok_json_result(val),
            Err(err) => domain_error_result("HEALTH_SERIALIZATION_FAILED", err.to_string()),
        }
    }

    fn handle_doctor(&self, arguments: &Value) -> ToolCallResult {
        if let Err(err) = validate_against_schema(arguments, &empty_object_schema()) {
            return domain_error_result(ERROR_CODE_INVALID_PARAMS, err);
        }
        let server_cfg = ServerConfig::new(self.config.workspace_root.clone(), true);
        match dispatch_tool_call(&self.backend, &server_cfg, "cad_status", &json!({})) {
            DispatchOutcome::Success(cad_status) => {
                let freecad = (self.freecad_probe)();
                ok_json_result(build_doctor_payload(cad_status, &freecad))
            }
            DispatchOutcome::DomainError(err) => domain_error_result(&err.error_code, err.message),
            DispatchOutcome::InvalidParams(msg) => {
                domain_error_result(ERROR_CODE_INVALID_PARAMS, msg)
            }
        }
    }

    fn handle_dfm_gates(&self, arguments: &Value) -> ToolCallResult {
        if let Err(err) = validate_against_schema(arguments, &dfm_gates_schema()) {
            return domain_error_result(ERROR_CODE_INVALID_PARAMS, err);
        }
        let mode = match arguments.get("mode").and_then(Value::as_str) {
            None | Some("prototype") => ReleaseMode::Prototype,
            Some("production") => ReleaseMode::Production,
            Some(other) => {
                return domain_error_result(
                    ERROR_CODE_INVALID_PARAMS,
                    format!("invalid mode '{other}' (expected 'prototype' or 'production')"),
                );
            }
        };
        let gates_path = arguments
            .get("gates_path")
            .and_then(Value::as_str)
            .map(PathBuf::from);
        let _job = self.active_jobs.begin("maker.dfm_gates");
        self.emit_run_event("owo_maker_dfm_gates", "running", "evaluating release gates");
        let report = run_dfm_gates_report(
            &self.config.workspace_root,
            gates_path.as_deref(),
            mode,
            true,
        );
        if report.passed {
            self.record_run(
                "owo_maker_dfm_gates",
                "ok",
                format!("dfm gates passed ({})", report.mode_label),
            );
            ok_json_result(report.payload)
        } else {
            let reason = report
                .error
                .unwrap_or_else(|| "release gates evaluation failed".to_owned());
            self.record_run("owo_maker_dfm_gates", "error", reason.clone());
            domain_error_result("DFM_GATES_FAILED", reason)
        }
    }

    fn handle_mcad_clash(&self, arguments: &Value) -> ToolCallResult {
        if let Err(err) = validate_against_schema(arguments, &mcad_clash_schema()) {
            return domain_error_result(ERROR_CODE_INVALID_PARAMS, err);
        }
        let _job = self.active_jobs.begin("maker.mcad_clash");
        self.emit_run_event(
            "owo_maker_mcad_clash",
            "running",
            "running MCAD interference check",
        );
        let server_cfg = ServerConfig::new(self.config.workspace_root.clone(), true);
        match dispatch_tool_call(&self.backend, &server_cfg, "mcad_inspect", arguments) {
            DispatchOutcome::Success(payload) => {
                self.record_run(
                    "owo_maker_mcad_clash",
                    "ok",
                    "owo_maker_mcad_clash succeeded".to_owned(),
                );
                ok_json_result(payload)
            }
            DispatchOutcome::DomainError(err) => {
                self.record_run(
                    "owo_maker_mcad_clash",
                    "error",
                    format!("{}: {}", err.error_code, err.message),
                );
                domain_error_result(&err.error_code, err.message)
            }
            DispatchOutcome::InvalidParams(msg) => {
                self.record_run(
                    "owo_maker_mcad_clash",
                    "error",
                    format!("invalid params: {msg}"),
                );
                domain_error_result(ERROR_CODE_INVALID_PARAMS, msg)
            }
        }
    }

    fn handle_config_get(&self, arguments: &Value) -> ToolCallResult {
        if let Err(err) = validate_against_schema(arguments, &empty_object_schema()) {
            return domain_error_result(ERROR_CODE_INVALID_PARAMS, err);
        }
        match self.effective_maker_config() {
            Ok((cfg, exists)) => ok_json_result(json!({
                "exists": exists,
                "config_path": self.config.maker_config_path.display().to_string(),
                "config": cfg,
            })),
            Err(err) => domain_error_result(
                "CONFIG_INVALID",
                format!("failed loading maker.toml fail-closed: {err}"),
            ),
        }
    }

    fn handle_config_propose(
        &self,
        arguments: &Value,
        tier: PolicyTier,
        approval_verified: bool,
    ) -> ToolCallResult {
        if tier == PolicyTier::ReadOnly {
            return domain_error_result(
                ERROR_CODE_READ_ONLY_MODE,
                "tool 'owo_maker_config_propose' requires write approval and is blocked in read-only mode",
            );
        }
        if let Err(err) = validate_against_schema(arguments, &config_propose_schema()) {
            return domain_error_result(ERROR_CODE_INVALID_PARAMS, err);
        }

        let Some(proposed_raw) = arguments.get("toml").and_then(Value::as_str) else {
            return domain_error_result(
                ERROR_CODE_INVALID_PARAMS,
                "owo_maker_config_propose requires string field 'toml'",
            );
        };
        let reason = arguments
            .get("reason")
            .and_then(Value::as_str)
            .unwrap_or("Proposed update to ~/.config/owo/maker.toml");

        let validated = match MakerConfig::from_toml(proposed_raw) {
            Ok(cfg) => cfg,
            Err(err) => {
                return domain_error_result(
                    "CONFIG_VALIDATION_FAILED",
                    format!("proposed maker.toml failed schema validation: {err}"),
                );
            }
        };
        let canonical_toml = match validated.to_toml() {
            Ok(rendered) => rendered,
            Err(err) => {
                return domain_error_result(
                    "CONFIG_VALIDATION_FAILED",
                    format!("failed rendering validated maker.toml: {err}"),
                );
            }
        };

        if approval_verified {
            return match save_to_path(&self.config.maker_config_path, &validated) {
                Ok(saved) => ok_json_result(json!({
                    "status": "approved_and_applied",
                    "config_path": saved.display().to_string(),
                })),
                Err(err) => domain_error_result(
                    "CONFIG_WRITE_FAILED",
                    format!("failed committing approved maker.toml: {err}"),
                ),
            };
        }

        let target = self.config.maker_config_path.display().to_string();
        match self.stage_approval(
            "owo_maker_config_propose",
            &format!("Overwrite maker.toml: {reason}"),
            vec![target.clone()],
            &canonical_toml,
            ApprovalAction::OverwriteMakerConfig {
                config_path: target,
                proposed_toml: canonical_toml.clone(),
            },
        ) {
            Ok(card) => ok_json_result(json!({
                "status": "pending_approval",
                "approval_id": card.approval_id,
                "message": "Pillar 5 Micro-Approval Card staged; confirm in owo ui maker to apply ~/.config/owo/maker.toml",
                "card": card,
            })),
            Err(err) => domain_error_result("APPROVAL_STAGE_FAILED", err.to_string()),
        }
    }

    fn handle_approvals_list(&self, arguments: &Value) -> ToolCallResult {
        if let Err(err) = validate_against_schema(arguments, &empty_object_schema()) {
            return domain_error_result(ERROR_CODE_INVALID_PARAMS, err);
        }
        match self.list_approvals() {
            Ok(cards) => {
                let pending = cards
                    .iter()
                    .filter(|c| c.status == ApprovalStatus::Pending)
                    .count();
                ok_json_result(json!({
                    "pending_count": pending,
                    "approvals": cards,
                }))
            }
            Err(err) => domain_error_result("APPROVAL_LIST_FAILED", err.to_string()),
        }
    }

    fn handle_dfm_check(&self, arguments: &Value) -> ToolCallResult {
        if let Err(err) = validate_against_schema(arguments, &dfm_check_schema()) {
            return domain_error_result(ERROR_CODE_INVALID_PARAMS, err);
        }

        let maker_cfg = match self.effective_maker_config() {
            Ok((cfg, _)) => cfg,
            Err(err) => {
                return domain_error_result(
                    "CONFIG_INVALID",
                    format!("failed loading maker.toml fail-closed: {err}"),
                );
            }
        };
        if !maker_cfg.local_only || maker_cfg.dfm.allow_cloud_upload {
            return domain_error_result(
                "DFM_POLICY_VIOLATION",
                "ADR-0014 invariant requires local_only = true and dfm.allow_cloud_upload = false",
            );
        }
        if !maker_cfg.dfm.enabled {
            return domain_error_result(
                "DFM_DISABLED",
                "offline DFM checks are disabled in ~/.config/owo/maker.toml (dfm.enabled = false)",
            );
        }

        let Some(profile_str) = arguments.get("profile").and_then(Value::as_str) else {
            return domain_error_result(
                ERROR_CODE_INVALID_PARAMS,
                "owo_maker_dfm_check requires string field 'profile'",
            );
        };
        let profile = match DfmProfile::from_profile_str(profile_str) {
            Ok(p) => p,
            Err(err) => return domain_error_result(ERROR_CODE_INVALID_PARAMS, err.to_string()),
        };

        let target_dir = match resolve_dfm_path(
            &self.config.workspace_root,
            arguments.get("dir").and_then(Value::as_str),
            true,
        ) {
            Ok(path) => path,
            Err(err) => return domain_error_result(ERROR_CODE_INVALID_PARAMS, err),
        };

        let metrics_path = match arguments.get("metrics_path").and_then(Value::as_str) {
            Some(raw) => match resolve_dfm_path(&self.config.workspace_root, Some(raw), false) {
                Ok(path) => Some(path),
                Err(err) => return domain_error_result(ERROR_CODE_INVALID_PARAMS, err),
            },
            None => None,
        };

        let metrics: Option<DfmMetrics> = match arguments.get("metrics") {
            Some(val) => match serde_json::from_value::<DfmMetrics>(val.clone()) {
                Ok(parsed) => Some(parsed),
                Err(err) => {
                    return domain_error_result(
                        ERROR_CODE_INVALID_PARAMS,
                        format!("invalid 'metrics' object: {err}"),
                    );
                }
            },
            None => None,
        };

        let mut request = DfmCheckRequest::new(profile, target_dir);
        request.metrics_path = metrics_path;
        request.metrics = metrics;

        let _job = self.active_jobs.begin("maker.dfm_check");
        self.emit_run_event(
            "owo_maker_dfm_check",
            "running",
            "running offline DFM check",
        );
        match run_dfm_check(&request) {
            Ok(report) => match serde_json::to_value(&report) {
                Ok(payload) => {
                    self.record_run(
                        "owo_maker_dfm_check",
                        if report.passed { "ok" } else { "error" },
                        format!("dfm check ({}) passed={}", report.profile, report.passed),
                    );
                    ok_json_result(payload)
                }
                Err(err) => domain_error_result("DFM_SERIALIZATION_FAILED", err.to_string()),
            },
            Err(err) => {
                self.record_run("owo_maker_dfm_check", "error", err.to_string());
                domain_error_result("DFM_CHECK_FAILED", err.to_string())
            }
        }
    }

    fn handle_runs_list(&self, arguments: &Value) -> ToolCallResult {
        if let Err(err) = validate_against_schema(arguments, &empty_object_schema()) {
            return domain_error_result(ERROR_CODE_INVALID_PARAMS, err);
        }
        // shortcut: in-memory per-process ring buffer; persist run history on disk once cross-CLI history is needed.
        let guard = self
            .recent_runs
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let runs: Vec<RunRecord> = guard.iter().cloned().collect();
        drop(guard);
        ok_json_result(json!({
            "count": runs.len(),
            "runs": runs,
        }))
    }

    fn emit_run_event(&self, wire_name: &str, state: &str, summary: impl Into<String>) {
        let Some(category) = run_category_for_tool(wire_name) else {
            return;
        };
        let sink = self
            .run_event_sink
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        let Some(sink) = sink else {
            return;
        };
        let timestamp_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let command = wire_to_command_name(wire_name)
            .unwrap_or("maker.status")
            .to_owned();
        sink(MakerRunStateEvent {
            wire_tool: wire_name.to_owned(),
            command,
            category: category.to_owned(),
            state: state.to_owned(),
            summary: summary.into(),
            timestamp_unix,
        });
    }

    fn record_run(&self, wire_name: &str, status: &str, summary: String) {
        let Some(category) = run_category_for_tool(wire_name) else {
            return;
        };
        let timestamp_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let mut guard = self
            .recent_runs
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        while guard.len() >= MAX_RECENT_RUNS {
            guard.pop_back();
        }
        guard.push_front(RunRecord {
            wire_tool: wire_name.to_owned(),
            category: category.to_owned(),
            status: status.to_owned(),
            summary: summary.clone(),
            timestamp_unix,
        });
        drop(guard);
        self.bump_state_revision();
        self.emit_run_event(wire_name, status, summary);
    }

    fn handle_cad_tool(
        &self,
        wire_name: &str,
        arguments: &Value,
        tier: PolicyTier,
        approval_verified: bool,
    ) -> ToolCallResult {
        let Some(internal_name) = wire_to_internal_tool(wire_name) else {
            return domain_error_result(
                ERROR_CODE_UNKNOWN_TOOL,
                format!("unknown OwO Maker tool '{wire_name}'"),
            );
        };

        let is_write = tool_invocation_requires_write(wire_name, arguments);

        if is_write && tier == PolicyTier::ReadOnly {
            return domain_error_result(
                ERROR_CODE_READ_ONLY_MODE,
                format!(
                    "tool '{wire_name}' requires write access and is blocked under services.maker.mode = read-only"
                ),
            );
        }

        if is_write {
            // Validate schema before staging a Micro-Approval Card so invalid payloads fail closed immediately.
            if let Some(def) = all_service_tool_defs(false)
                .into_iter()
                .find(|d| d.name == wire_name)
                && let Err(err) = validate_against_schema(arguments, &def.input_schema)
            {
                return domain_error_result(
                    ERROR_CODE_INVALID_PARAMS,
                    format!("invalid arguments for tool '{wire_name}': {err}"),
                );
            }

            let approval_reason = if approval_verified {
                None
            } else {
                self.write_approval_reason(wire_name, arguments, tier)
            };
            if let Some((reason, targets)) = approval_reason {
                let preview =
                    serde_json::to_string_pretty(arguments).unwrap_or_else(|_| "{}".to_owned());
                return match self.stage_approval(
                    wire_name,
                    &format!("{wire_name}: {reason}"),
                    targets,
                    &preview,
                    ApprovalAction::ToolWrite {
                        wire_tool: wire_name.to_owned(),
                        internal_tool: internal_name.to_owned(),
                        arguments: arguments.clone(),
                        reason,
                    },
                ) {
                    Ok(card) => {
                        self.record_run(
                            wire_name,
                            "pending_approval",
                            format!("Staged Micro-Approval Card {}", card.approval_id),
                        );
                        ok_json_result(json!({
                            "status": "pending_approval",
                            "approval_id": card.approval_id,
                            "message": format!(
                                "Pillar 5 Micro-Approval Card staged for '{wire_name}'; confirm in owo ui maker to apply"
                            ),
                            "card": card,
                        }))
                    }
                    Err(err) => domain_error_result("APPROVAL_STAGE_FAILED", err.to_string()),
                };
            }
        }

        let _job = is_long_running_tool(wire_name).then(|| {
            let label = wire_to_command_name(wire_name).unwrap_or(wire_name);
            self.active_jobs.begin(label)
        });
        self.emit_run_event(wire_name, "running", format!("{wire_name} started"));

        let server_cfg = ServerConfig::new(
            self.config.workspace_root.clone(),
            tier == PolicyTier::ReadOnly,
        );
        match dispatch_tool_call(&self.backend, &server_cfg, internal_name, arguments) {
            DispatchOutcome::Success(payload) => {
                self.maybe_record_print_handoff(wire_name, arguments, &payload);
                self.record_run(wire_name, "ok", format!("{wire_name} succeeded"));
                ok_json_result(payload)
            }
            DispatchOutcome::DomainError(err) => {
                self.record_run(
                    wire_name,
                    "error",
                    format!("{}: {}", err.error_code, err.message),
                );
                domain_error_result(&err.error_code, err.message)
            }
            DispatchOutcome::InvalidParams(msg) => {
                self.record_run(wire_name, "error", format!("invalid params: {msg}"));
                domain_error_result(ERROR_CODE_INVALID_PARAMS, msg)
            }
        }
    }

    /// Determines whether a write tool call must stage a Pillar 5 Micro-Approval Card.
    ///
    /// - `owo_maker_ecad_check_drc(save_board: true)` ALWAYS requires human approval (`allow_unapproved_writes = false`).
    /// - `PolicyTier::PromptUser` ALWAYS stages a Micro-Approval Card for write tools.
    /// - `PolicyTier::Allow` stages a Micro-Approval Card if target paths would overwrite an existing
    ///   frozen baseline CAD/ECAD source file (`.step`, `.stp`, `.kicad_pcb`, `.kicad_sch`, `.kicad_pro`, `maker.toml`).
    fn write_approval_reason(
        &self,
        wire_name: &str,
        arguments: &Value,
        tier: PolicyTier,
    ) -> Option<(String, Vec<String>)> {
        let targets = extract_target_paths(wire_name, arguments);
        if wire_name == "owo_maker_ecad_check_drc"
            && arguments
                .get("save_board")
                .and_then(Value::as_bool)
                .unwrap_or(false)
        {
            return Some((
                "overwrites baseline KiCad .kicad_pcb file in place (save_board = true)".to_owned(),
                targets,
            ));
        }

        if tier == PolicyTier::PromptUser {
            return Some((
                "services.maker.mode = prompt-user requires human Micro-Approval Card confirmation"
                    .to_owned(),
                targets,
            ));
        }

        let baseline_hits = self.find_existing_baseline_targets(&targets);
        if !baseline_hits.is_empty() {
            return Some((
                "target path contains existing frozen baseline CAD/ECAD source files (allow_unapproved_writes = false)"
                    .to_owned(),
                baseline_hits,
            ));
        }

        None
    }

    fn find_existing_baseline_targets(&self, targets: &[String]) -> Vec<String> {
        let mut hits = Vec::new();
        for raw in targets {
            let candidate = if Path::new(raw).is_absolute() {
                PathBuf::from(raw)
            } else {
                self.config.workspace_root.join(raw)
            };
            if is_existing_baseline_path(&candidate) {
                hits.push(raw.clone());
            }
        }
        hits
    }
    /// Builds the structured health snapshot shared by `ServiceHandler::health` and `maker.health`.
    #[must_use]
    pub fn build_health_result(&self) -> HealthResult {
        let policy = self.effective_policy();
        let pending_approvals = self
            .list_approvals()
            .map(|cards| {
                cards
                    .iter()
                    .filter(|c| c.status == ApprovalStatus::Pending)
                    .count()
            })
            .unwrap_or(0);
        let recent_runs_count = self
            .recent_runs
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len();
        let active_jobs = self.active_jobs.active_count();
        let busy_reason = self.active_jobs.busy_reason();
        let status = if policy.tier == PolicyTier::Off {
            HealthStatus::Degraded
        } else {
            HealthStatus::Ok
        };
        let mut details = json!({
            "policy_tier": policy.tier.as_str(),
            "fail_closed_reason": policy.fail_closed_reason,
            "pending_approvals": pending_approvals,
            "recent_runs_count": recent_runs_count,
            "active_jobs": active_jobs,
            "busy_reason": busy_reason,
            "local_only": true,
            "allow_cloud_upload": false,
            "allow_unapproved_writes": false,
            "owo_ctl_protocol_semver": owo_ctl::PROTOCOL_VERSION_STR,
        });
        if let Some(negotiated) = self.negotiated_protocol_semver()
            && let Some(obj) = details.as_object_mut()
        {
            obj.insert(
                "negotiated_protocol_semver".to_owned(),
                Value::String(negotiated),
            );
        }
        HealthResult {
            status,
            service: SERVICE_NAME.to_owned(),
            version: self.config.service_version.clone(),
            uptime_secs: self.started_at.elapsed().as_secs(),
            details,
        }
    }
}

impl<B: CadToolBackend> ServiceHandler for MakerService<B> {
    fn ping(&self, _peer: &PeerCredentials) -> Result<PingResult, IpcError> {
        Ok(PingResult {
            ok: true,
            service: SERVICE_NAME.to_owned(),
            version: self.config.service_version.clone(),
            pid: std::process::id(),
        })
    }

    fn health(&self, _peer: &PeerCredentials) -> Result<HealthResult, IpcError> {
        Ok(self.build_health_result())
    }

    fn describe(&self, _peer: &PeerCredentials) -> Result<ServiceDescribeResult, IpcError> {
        Ok(ServiceDescribeResult {
            service: SERVICE_NAME.to_owned(),
            version: self.config.service_version.clone(),
            protocol_version: SERVICE_RPC_VERSION,
            protocol_semver: Some(SERVICE_RPC_SEMVER.to_owned()),
            tools: self.list_tools(),
        })
    }

    fn call_tool(
        &self,
        _peer: &PeerCredentials,
        params: ToolCallParams,
    ) -> Result<ToolCallResult, IpcError> {
        let args = if params.arguments.is_null() {
            Value::Object(serde_json::Map::new())
        } else {
            params.arguments
        };
        Ok(self.invoke_tool(&params.name, &args))
    }
}

/// Maps a canonical `maker.<action>` command name to its `owo_maker_*` wire tool name.
#[must_use]
pub fn command_to_wire_tool(command: &str) -> Option<&'static str> {
    MAKER_COMMAND_MAPPINGS
        .iter()
        .find_map(|&(cmd, wire)| (cmd == command).then_some(wire))
}

/// Maps a canonical `owo_maker_*` wire tool name to its `maker.<action>` command name.
#[must_use]
pub fn wire_to_command_name(wire_name: &str) -> Option<&'static str> {
    let normalized = normalize_wire_tool_alias(wire_name);
    MAKER_COMMAND_MAPPINGS
        .iter()
        .find_map(|&(cmd, wire)| (wire == normalized).then_some(cmd))
}

/// Normalizes accepted legacy/spec wire aliases (`owo_maker_cad_status` -> `owo_maker_status`).
fn normalize_wire_tool_alias(wire_name: &str) -> &str {
    match wire_name {
        "owo_maker_cad_status" => "owo_maker_status",
        other => other,
    }
}

/// Maps a canonical `owo_maker_*` wire tool name to its underlying `owo-cad-mcp` tool name.
#[must_use]
pub fn wire_to_internal_tool(wire_name: &str) -> Option<&'static str> {
    let normalized = normalize_wire_tool_alias(wire_name);
    CAD_TOOL_MAPPINGS
        .iter()
        .find_map(|&(wire, internal)| (wire == normalized).then_some(internal))
}

/// Maps an underlying `owo-cad-mcp` tool name to its canonical `owo_maker_*` wire name.
#[must_use]
pub fn internal_to_wire_tool(internal_name: &str) -> Option<&'static str> {
    CAD_TOOL_MAPPINGS
        .iter()
        .find_map(|&(wire, internal)| (internal == internal_name).then_some(wire))
}

/// Returns `true` when `wire_name` is a registered `owo_maker_*` tool.
#[must_use]
pub fn is_known_wire_tool(wire_name: &str) -> bool {
    wire_to_command_name(wire_name).is_some()
}

/// Returns `true` when invoking `wire_name` with `arguments` performs a write or mutation.
#[must_use]
pub fn tool_invocation_requires_write(wire_name: &str, arguments: &Value) -> bool {
    match normalize_wire_tool_alias(wire_name) {
        "owo_maker_version"
        | "owo_maker_health"
        | "owo_maker_doctor"
        | "owo_maker_status"
        | "owo_maker_mcad_inspect"
        | "owo_maker_mcad_clash"
        | "owo_maker_ecad_inspect"
        | "owo_maker_ecad_test_connections"
        | "owo_maker_blender_verify"
        | "owo_maker_dfm_check"
        | "owo_maker_dfm_gates"
        | "owo_maker_config_get"
        | "owo_maker_approvals_list"
        | "owo_maker_runs_list" => false,
        "owo_maker_ecad_check_drc" => arguments
            .get("save_board")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        _ => true,
    }
}

fn is_long_running_tool(wire_name: &str) -> bool {
    matches!(
        normalize_wire_tool_alias(wire_name),
        "owo_maker_mcad_build"
            | "owo_maker_mcad_inspect"
            | "owo_maker_mcad_clash"
            | "owo_maker_ecad_inspect"
            | "owo_maker_ecad_test_connections"
            | "owo_maker_ecad_route"
            | "owo_maker_ecad_check_drc"
            | "owo_maker_ecad_export"
            | "owo_maker_blender_verify"
            | "owo_maker_blender_render"
            | "owo_maker_dfm_check"
            | "owo_maker_dfm_gates"
            | "owo_maker_fab_pack_pcbway"
            | "owo_maker_fab_pack_bambu"
    )
}

fn summary_state_str(state: SummaryState) -> &'static str {
    match state {
        SummaryState::Idle => "idle",
        SummaryState::Thinking => "thinking",
        SummaryState::Working => "working",
        SummaryState::Happy => "happy",
        SummaryState::Alert => "alert",
        SummaryState::Sleeping => "sleeping",
        _ => "idle",
    }
}

fn truncate_str(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

fn extract_print_handoff(
    wire_name: &str,
    arguments: &Value,
    payload: &Value,
) -> Option<PrintHandoffMetadata> {
    let kind = match normalize_wire_tool_alias(wire_name) {
        "owo_maker_fab_pack_bambu" => "bambu",
        "owo_maker_fab_pack_pcbway" => "pcbway",
        _ => return None,
    };
    let pick_str = |key: &str| -> Option<String> {
        payload
            .get(key)
            .and_then(Value::as_str)
            .or_else(|| arguments.get(key).and_then(Value::as_str))
            .map(|s| truncate_str(s, 256))
    };
    let output_3mf = pick_str("output_3mf").or_else(|| {
        payload
            .get("plate")
            .and_then(|p| p.get("output_3mf"))
            .and_then(Value::as_str)
            .map(|s| truncate_str(s, 256))
    });
    let output_step = pick_str("output_step").or_else(|| {
        payload
            .get("plate")
            .and_then(|p| p.get("output_step"))
            .and_then(Value::as_str)
            .map(|s| truncate_str(s, 256))
    });
    let output_dir = pick_str("output_dir");
    let profile = pick_str("profile").or_else(|| pick_str("preset"));
    let target_name = pick_str("target_name");
    let revision = pick_str("revision");
    let updated_at_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    Some(PrintHandoffMetadata {
        ready: true,
        kind: kind.to_owned(),
        output_3mf,
        output_step,
        output_dir,
        profile,
        target_name,
        revision,
        updated_at_unix,
    })
}

/// Builds the full `owo_maker_*` Service RPC v1 tool catalog from `owo-cad-mcp` plus Pillar 5 tools.
#[must_use]
pub fn all_service_tool_defs(read_only: bool) -> Vec<ServiceToolDef> {
    let mut defs = Vec::new();
    for raw in tool_definitions_json(read_only) {
        let Some(internal_name) = raw.get("name").and_then(Value::as_str) else {
            continue;
        };
        let Some(wire_name) = internal_to_wire_tool(internal_name) else {
            continue;
        };
        let description = raw
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let input_schema = raw
            .get("inputSchema")
            .cloned()
            .unwrap_or_else(empty_object_schema);
        let read_only_hint = raw
            .get("annotations")
            .and_then(|a| a.get("readOnlyHint"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let destructive_hint = raw
            .get("annotations")
            .and_then(|a| a.get("destructiveHint"))
            .and_then(Value::as_bool)
            .unwrap_or(!read_only_hint);
        defs.push(ServiceToolDef {
            name: wire_name.to_owned(),
            description,
            input_schema,
            read_only: read_only_hint,
            destructive: destructive_hint,
        });
    }

    defs.push(ServiceToolDef {
        name: "owo_maker_version".to_owned(),
        description: "Return OwO Maker binary/service identity and version (read-only).".to_owned(),
        input_schema: empty_object_schema(),
        read_only: true,
        destructive: false,
    });
    defs.push(ServiceToolDef {
        name: "owo_maker_health".to_owned(),
        description: "Return OwO Maker daemon health, policy tier, active jobs, and approval counts (read-only)."
            .to_owned(),
        input_schema: empty_object_schema(),
        read_only: true,
        destructive: false,
    });
    defs.push(ServiceToolDef {
        name: "owo_maker_doctor".to_owned(),
        description: "Probe local Apple Silicon FOSS toolchains (uv/build123d, kicad-cli, blender, optional FreeCAD) offline (read-only)."
            .to_owned(),
        input_schema: empty_object_schema(),
        read_only: true,
        destructive: false,
    });
    defs.push(ServiceToolDef {
        name: "owo_maker_mcad_clash".to_owned(),
        description: "Run read-only OpenCASCADE STEP-to-STEP interference and clash checks across two or more STEP files."
            .to_owned(),
        input_schema: mcad_clash_schema(),
        read_only: true,
        destructive: false,
    });
    defs.push(ServiceToolDef {
        name: "owo_maker_dfm_gates".to_owned(),
        description: "Evaluate declarative offline release-gates.toml under prototype or production mode (read-only)."
            .to_owned(),
        input_schema: dfm_gates_schema(),
        read_only: true,
        destructive: false,
    });
    defs.push(ServiceToolDef {
        name: "owo_maker_config_get".to_owned(),
        description:
            "Inspect the validated local ~/.config/owo/maker.toml configuration (read-only)."
                .to_owned(),
        input_schema: empty_object_schema(),
        read_only: true,
        destructive: false,
    });
    defs.push(ServiceToolDef {
        name: "owo_maker_config_propose".to_owned(),
        description: "Validate a proposed ~/.config/owo/maker.toml update and stage a Pillar 5 Micro-Approval Card (never silently writes config)."
            .to_owned(),
        input_schema: config_propose_schema(),
        read_only: false,
        destructive: true,
    });
    defs.push(ServiceToolDef {
        name: "owo_maker_approvals_list".to_owned(),
        description: "List staged Pillar 5 Micro-Approval Cards for OwO Maker (read-only)."
            .to_owned(),
        input_schema: empty_object_schema(),
        read_only: true,
        destructive: false,
    });
    defs.push(ServiceToolDef {
        name: "owo_maker_dfm_check".to_owned(),
        description: "Run deterministic 100% offline DFM rule checks (PCBWay, JLCPCB, OSH Park, generic) with zero cloud uploads (read-only)."
            .to_owned(),
        input_schema: dfm_check_schema(),
        read_only: true,
        destructive: false,
    });
    defs.push(ServiceToolDef {
        name: "owo_maker_runs_list".to_owned(),
        description: "List recent local MCAD, ECAD, DFM, and Blender render runs (read-only)."
            .to_owned(),
        input_schema: empty_object_schema(),
        read_only: true,
        destructive: false,
    });

    defs
}

fn run_category_for_tool(wire_name: &str) -> Option<&'static str> {
    match normalize_wire_tool_alias(wire_name) {
        "owo_maker_mcad_build" | "owo_maker_mcad_inspect" | "owo_maker_mcad_clash" => Some("mcad"),
        "owo_maker_ecad_inspect"
        | "owo_maker_ecad_test_connections"
        | "owo_maker_ecad_route"
        | "owo_maker_ecad_check_drc"
        | "owo_maker_ecad_export" => Some("ecad"),
        "owo_maker_dfm_check"
        | "owo_maker_dfm_gates"
        | "owo_maker_fab_pack_pcbway"
        | "owo_maker_fab_pack_bambu" => Some("dfm"),
        "owo_maker_blender_verify" | "owo_maker_blender_render" => Some("render"),
        _ => None,
    }
}

fn mcad_clash_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["clash_step_paths"],
        "properties": {
            "clash_step_paths": {
                "type": "array",
                "items": { "type": "string", "minLength": 1 },
                "minItems": 2,
                "description": "Two or more workspace-relative or absolute STEP file paths to check for pairwise interference."
            },
            "tolerance_mm3": {
                "type": "number",
                "minimum": 0.0,
                "description": "Optional minimum intersection volume in mm^3 treated as a clash."
            },
            "timeout_secs": {
                "type": "integer",
                "minimum": 1,
                "description": "Optional bounded wall-clock timeout in seconds."
            }
        }
    })
}

fn dfm_gates_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "gates_path": {
                "type": "string",
                "minLength": 1,
                "maxLength": 1024,
                "description": "Optional path to release-gates.toml (defaults to workspace release-gates.toml)."
            },
            "mode": {
                "type": "string",
                "enum": ["prototype", "production"],
                "description": "Release gate evaluation mode (defaults to prototype)."
            }
        }
    })
}

fn empty_object_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "properties": {}
    })
}

fn config_propose_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["toml"],
        "properties": {
            "toml": {
                "type": "string",
                "minLength": 1,
                "maxLength": 262144,
                "description": "Complete proposed maker.toml document matching maker.schema.json."
            },
            "reason": {
                "type": "string",
                "minLength": 1,
                "maxLength": 256,
                "description": "Plain-English summary shown on the Micro-Approval Card."
            }
        }
    })
}

fn dfm_check_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["profile"],
        "properties": {
            "profile": {
                "type": "string",
                "enum": ["pcbway", "jlcpcb", "oshpark", "generic"],
                "description": "Offline fabrication rule profile to evaluate."
            },
            "dir": {
                "type": "string",
                "minLength": 1,
                "maxLength": 1024,
                "description": "Optional target fabrication directory (relative to workspace or absolute)."
            },
            "metrics_path": {
                "type": "string",
                "minLength": 1,
                "maxLength": 1024,
                "description": "Optional path to a JSON DfmMetrics file."
            },
            "metrics": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "min_wall_thickness_mm": { "type": "number", "minimum": 0.0 },
                    "min_trace_width_mm": { "type": "number", "minimum": 0.0 },
                    "min_trace_space_mm": { "type": "number", "minimum": 0.0 },
                    "min_drill_diameter_mm": { "type": "number", "minimum": 0.0 },
                    "min_annular_ring_mm": { "type": "number", "minimum": 0.0 },
                    "min_solder_mask_dam_mm": { "type": "number", "minimum": 0.0 }
                }
            }
        }
    })
}

fn resolve_dfm_path(
    workspace_root: &Path,
    raw: Option<&str>,
    is_dir: bool,
) -> Result<PathBuf, String> {
    let canonical_ws = fs::canonicalize(workspace_root).map_err(|err| {
        format!(
            "failed to canonicalize workspace `{}`: {err}",
            workspace_root.display()
        )
    })?;
    if canonical_ws.starts_with(Path::new("/tmp"))
        || canonical_ws.starts_with(Path::new("/private/tmp"))
    {
        return Err(format!(
            "workspace `{}` resolves inside forbidden shared temp root",
            canonical_ws.display()
        ));
    }
    let Some(raw_str) = raw else {
        return Ok(canonical_ws);
    };
    if raw_str.is_empty()
        || raw_str.bytes().any(|b| b == 0)
        || raw_str.chars().any(char::is_control)
    {
        return Err("DFM path must be non-empty and free of NUL/control characters".to_owned());
    }
    let path = Path::new(raw_str);
    if path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err("DFM path must not contain '..' traversal segments".to_owned());
    }
    let candidate = if path.is_absolute() {
        path.to_path_buf()
    } else {
        canonical_ws.join(path)
    };
    let check_target = if is_dir {
        candidate.as_path()
    } else {
        candidate.parent().unwrap_or(canonical_ws.as_path())
    };
    let canonical_target = fs::canonicalize(check_target).map_err(|err| {
        format!(
            "failed to resolve workspace DFM path `{}`: {err}",
            candidate.display()
        )
    })?;
    if canonical_target.starts_with(Path::new("/tmp"))
        || canonical_target.starts_with(Path::new("/private/tmp"))
    {
        return Err(format!(
            "DFM path `{}` resolves inside forbidden shared temp root",
            canonical_target.display()
        ));
    }
    if !canonical_target.starts_with(&canonical_ws) {
        return Err(format!(
            "DFM path `{}` escapes workspace `{}`",
            candidate.display(),
            canonical_ws.display()
        ));
    }
    Ok(candidate)
}

/// Maximum recursion depth when scanning an existing output directory for frozen baselines.
const MAX_BASELINE_SCAN_DEPTH: usize = 8;
/// Maximum directory entries inspected during a baseline scan before escalating fail-closed.
const MAX_BASELINE_SCAN_ENTRIES: usize = 2048;

fn extract_target_paths(wire_name: &str, arguments: &Value) -> Vec<String> {
    let mut paths = Vec::new();
    let Some(obj) = arguments.as_object() else {
        return paths;
    };

    for key in ["output_dir", "output_path"] {
        if let Some(val) = obj.get(key).and_then(Value::as_str) {
            paths.push(val.to_owned());
        }
    }

    if wire_name == "owo_maker_ecad_check_drc"
        && obj
            .get("save_board")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        && let Some(pcb) = obj.get("pcb_path").and_then(Value::as_str)
    {
        paths.push(pcb.to_owned());
    }

    if let Some(glb) = obj.get("glb_export").and_then(Value::as_object) {
        for key in ["output_path", "manifest_path"] {
            if let Some(val) = glb.get(key).and_then(Value::as_str) {
                paths.push(val.to_owned());
            }
        }
    }

    for array_key in ["renders", "stl_exports"] {
        if let Some(items) = obj.get(array_key).and_then(Value::as_array) {
            for item in items {
                if let Some(out) = item.get("output_path").and_then(Value::as_str) {
                    paths.push(out.to_owned());
                }
            }
        }
    }

    paths
}

fn is_existing_baseline_path(path: &Path) -> bool {
    let mut visited = 0usize;
    scan_baseline_path(path, 0, &mut visited)
}

fn scan_baseline_path(path: &Path, depth: usize, visited: &mut usize) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    // Treat symlinks at a write target fail-closed so they always escalate to human approval.
    if meta.file_type().is_symlink() {
        return true;
    }
    if meta.is_file() {
        return is_baseline_filename(path);
    }
    if meta.is_dir() {
        if depth >= MAX_BASELINE_SCAN_DEPTH {
            return true;
        }
        let Ok(entries) = fs::read_dir(path) else {
            return true;
        };
        for entry in entries.flatten() {
            *visited += 1;
            if *visited > MAX_BASELINE_SCAN_ENTRIES {
                return true;
            }
            if scan_baseline_path(&entry.path(), depth + 1, visited) {
                return true;
            }
        }
    }
    false
}

fn is_baseline_filename(path: &Path) -> bool {
    if path.file_name().and_then(|n| n.to_str()) == Some("maker.toml") {
        return true;
    }
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    FROZEN_BASELINE_EXTENSIONS
        .iter()
        .any(|candidate| ext.eq_ignore_ascii_case(candidate))
}

fn ok_json_result(payload: Value) -> ToolCallResult {
    let text = serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_owned());
    ToolCallResult {
        content: vec![ToolContent::text(text)],
        is_error: false,
    }
}

fn domain_error_result(error_code: &str, message: impl Into<String>) -> ToolCallResult {
    let message = message.into();
    let payload = json!({
        "error_code": error_code,
        "message": message,
    });
    let text = serde_json::to_string(&payload)
        .unwrap_or_else(|_| format!("{{\"error_code\":\"{error_code}\"}}"));
    ToolCallResult {
        content: vec![ToolContent::text(text)],
        is_error: true,
    }
}

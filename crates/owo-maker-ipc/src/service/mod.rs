//! Pillar 5 `owo_maker_*` Service RPC v1 implementation: canonical tool catalog,
//! live `mcp-policy.toml` enforcement (default-open when absent, fail-closed on tamper/error),
//! and opt-in Micro-Approval Card staging.

use std::collections::VecDeque;
use std::io::Write as _;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use owo_cad_mcp::CadToolBackend;
use owo_ctl::{
    LogContext, LogLevel, MAX_EVENT_PAYLOAD_BYTES, MAX_STATE_PAYLOAD_BYTES, OwoLogger,
    StatePublishParams, SummaryState,
};
use owo_maker_config::{MakerConfig, MakerConfigError, load_from_path};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::approvals::{
    ApprovalAction, ApprovalBackend, ApprovalDecision, ApprovalStatus, ApprovalStore,
    MicroApprovalCard,
};
use crate::doctor::{FreecadStatus, probe_freecad};
use crate::error::IpcError;
use crate::logging::emit_maker_log;
use crate::peer::PeerCredentials;
use crate::policy::{LoadedPolicy, PolicyTier, load_maker_policy};
use crate::rpc::{
    HealthResult, PingResult, SERVICE_RPC_SEMVER, SERVICE_RPC_VERSION, ServiceDescribeResult,
    ServiceHandler, ServiceToolDef, ToolCallParams, ToolCallResult,
};
use crate::security::scan_json_for_secrets;

mod catalog;
mod handlers;

pub use catalog::{
    all_service_tool_defs, command_to_wire_tool, internal_to_wire_tool, is_known_wire_tool,
    tool_invocation_requires_write, wire_to_command_name, wire_to_internal_tool,
};
use catalog::{
    config_propose_schema, dfm_check_schema, dfm_gates_schema, domain_error_result,
    empty_object_schema, extract_print_handoff, extract_target_paths, is_existing_baseline_path,
    is_long_running_tool, mcad_clash_schema, normalize_wire_tool_alias, ok_json_result,
    resolve_dfm_path, run_category_for_tool, summary_state_str, truncate_str,
};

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
pub const MAKER_COMMAND_MAPPINGS: [(&str, &str); 25] = [
    ("maker.version", "owo_maker_version"),
    ("maker.health", "owo_maker_health"),
    ("maker.doctor", "owo_maker_doctor"),
    ("maker.status", "owo_maker_status"),
    ("maker.mcad_build", "owo_maker_mcad_build"),
    ("maker.mcad_step_to_glb", "owo_maker_mcad_step_to_glb"),
    ("maker.mcad_inspect", "owo_maker_mcad_inspect"),
    ("maker.mcad_clash", "owo_maker_mcad_clash"),
    (
        "maker.freecad_techdraw_export",
        "owo_maker_freecad_techdraw_export",
    ),
    ("maker.ecad_inspect", "owo_maker_ecad_inspect"),
    (
        "maker.ecad_test_connections",
        "owo_maker_ecad_test_connections",
    ),
    ("maker.ecad_check_drc", "owo_maker_ecad_check_drc"),
    ("maker.ecad_export", "owo_maker_ecad_export"),
    ("maker.ecad_jobset", "owo_maker_ecad_jobset"),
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
const CAD_TOOL_MAPPINGS: [(&str, &str); 15] = [
    ("owo_maker_status", "cad_status"),
    ("owo_maker_ecad_inspect", "ecad_inspect"),
    ("owo_maker_ecad_test_connections", "ecad_test_connections"),
    ("owo_maker_ecad_route", "ecad_route"),
    ("owo_maker_ecad_check_drc", "ecad_check_drc"),
    ("owo_maker_ecad_export", "ecad_export"),
    ("owo_maker_ecad_jobset", "ecad_jobset"),
    ("owo_maker_mcad_build", "mcad_build"),
    ("owo_maker_mcad_step_to_glb", "mcad_step_to_glb"),
    ("owo_maker_mcad_inspect", "mcad_inspect"),
    (
        "owo_maker_freecad_techdraw_export",
        "freecad_techdraw_export",
    ),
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
    /// Path to `~/.config/owo/mcp-policy.toml` (re-evaluated on every call; default-open when absent, fail-closed on tamper/error).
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
    /// Optional primary output artifact path (e.g. `.step`, `.stl`, `.3mf`, `.glb`) for UI preview and Print handoff.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_path: Option<String>,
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
    logger: Option<Arc<OwoLogger>>,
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
            logger: None,
            started_at: Instant::now(),
        }
    }

    /// Attaches an explicit [`OwoLogger`] (useful for isolated tests without touching the
    /// process-wide global logger singleton).
    #[must_use]
    pub fn with_logger(mut self, logger: Arc<OwoLogger>) -> Self {
        self.logger = Some(logger);
        self
    }

    /// Emits a structured JSONL log record via the attached [`OwoLogger`] or global singleton.
    pub fn emit_log(&self, level: LogLevel, target: &str, event: &str, fields: Map<String, Value>) {
        emit_maker_log(
            self.logger.as_deref(),
            level,
            target,
            event,
            LogContext::default(),
            fields,
        );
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

    /// Loads `mcp-policy.toml` (default-open when absent, fail-closed on tamper/error) and applies any `--read-only` clamp.
    #[must_use]
    pub fn effective_policy(&self) -> LoadedPolicy {
        let mut policy =
            load_maker_policy(&self.config.policy_path, self.config.profile.as_deref());
        if self.config.force_read_only && policy.tier != PolicyTier::Off {
            policy.tier = PolicyTier::ReadOnly;
            policy.allow_unapproved_writes = false;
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

//! `owo-ctl/v1` bidirectional control-plane daemon client for OwO Maker (`service_id = "maker"`).
//!
//! Runs on a `QOS_CLASS_UTILITY` background thread:
//! - Connects to `owod.sock` with fail-closed peer authentication and `EVFILT_VNODE` + jittered
//!   exponential backoff (`250 ms..10 s`; `100–250 ms` fast reconnect after `hub.draining` or
//!   `ctl.evicted`).
//! - Transitions to fail-closed `SecurityHalted` (zero retry loop + single plain-English
//!   diagnostic) on `CtlError::{InsecurePermissions, SymlinkRefused, PeerUidMismatch, PeerAuth}`.
//! - Performs `hello` + `register` with the complete 22-command `AbilityManifest`, `maker.run.state`
//!   event spec, and 5 `maker` UI surfaces.
//! - Dispatches `command.invoke` onto bounded worker threads so `15 s` `health.report`,
//!   `ping`/`pong`, `theme.set`, `config.changed`, `update.prepare`, and `update.drain` never
//!   suffer head-of-line blocking.
//! - Enforces `RULE-036` secret scanning, `<= 262_144` B frame caps, `<= 4_096` B event caps,
//!   `mcp-policy.toml`, Pillar 5 single-use `approval_token` binding, and `(file, blake3)` echo
//!   suppression shared with the standalone local `kqueue` `maker.toml` watcher.

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use owo_cad_mcp::CadToolBackend;
use owo_ctl::{
    AbilityManifest, AuditToken, BackoffConfig, ClientIdentity, CommandInvokeParams,
    CommandInvokeResult, CommandSpec, ConfigChangedParams, ConfigGetParams, ConfigGetResult,
    CtlClient, CtlError, DirWatcher, Envelope, ErrorCode, ErrorObject, EventSpec,
    EventSubscribeParams, FrameDecoder, HealthReportParams, HelloParams, HubDrainingParams,
    MAX_EVENT_PAYLOAD_BYTES, MAX_FRAME_BYTES, MAX_INFLIGHT_REQUESTS, MAX_SUN_PATH_BYTES,
    MIN_PROTOCOL_VERSION, PROTOCOL_NAME, PROTOCOL_VERSION, PeerAuthPolicy, PeerRole, PollInterest,
    ReadinessState, ReconnectMachine, RegisterParams, RiskTier, ServiceHealthStatus, SplitStream,
    SubsystemHealth, SurfaceSpec, ThemePreset, ThemeSetParams, ThemeSetResult,
    UnsupportedVersionData, UpdateDrainParams, UpdateDrainResult, UpdatePrepareParams,
    UpdatePrepareResult, UpdateReadinessParams, encode_frame, is_valid_approval_id, wait_ready,
};
use owo_maker_config::load_from_path;
use serde_json::{Map, Value, json};

use crate::approvals::OwodApprovalBackend;

use crate::peer::default_peer_auth_policy;
use crate::policy::PolicyTier;
use crate::security::{ApprovalTokenStore, blake3_hex, scan_json_for_secrets};
use crate::service::{
    MAKER_COMMAND_MAPPINGS, MakerRunStateEvent, MakerService, SERVICE_NAME, all_service_tool_defs,
    command_to_wire_tool, tool_invocation_requires_write,
};

/// Apple `QOS_CLASS_UTILITY` value (`0x11`) from `<sys/qos.h>`.
const QOS_CLASS_UTILITY: libc::c_uint = 0x11;

/// Default periodic `health.report` interval (`15 s` per `owo-ctl/v1` spec).
pub const DEFAULT_HEALTH_REPORT_INTERVAL: Duration = Duration::from_secs(15);

/// Default minimum coalesce/debounce interval between rapid `state.publish` frames.
pub const DEFAULT_STATE_DEBOUNCE: Duration = Duration::from_millis(25);

/// Bounded outbound frame queue depth per `owod.sock` session.
const OUTBOUND_QUEUE_CAP: usize = 64;

/// Maximum `maker.toml` bytes read for local BLAKE3 echo-suppression hashing (256 KiB).
const MAX_LOCAL_CONFIG_BYTES: usize = 256 * 1024;

// `pthread_set_qos_class_self_np` is exported by `/usr/lib/libSystem.B.dylib` (Zone B1 allowlisted).
unsafe extern "C" {
    fn pthread_set_qos_class_self_np(
        qos_class: libc::c_uint,
        relative_priority: libc::c_int,
    ) -> libc::c_int;
}

/// Lowers the current background thread to Apple `QOS_CLASS_UTILITY` (`0x11`) so control-plane
/// heartbeats and directory watchers run on efficiency cores without contending with CAD/UI work.
pub fn set_current_thread_utility_qos() {
    // SAFETY: `pthread_set_qos_class_self_np` is thread-safe and operates only on the calling thread.
    let _ = unsafe { pthread_set_qos_class_self_np(QOS_CLASS_UTILITY, 0) };
}

/// Capabilities advertised by `owo-maker` during `hello` and `register`.
#[must_use]
pub fn maker_capabilities() -> Vec<String> {
    vec![
        "command.invoke".to_owned(),
        "health.report".to_owned(),
        "update.lifecycle".to_owned(),
        "theme.sync".to_owned(),
        "config.sync".to_owned(),
        "event.emit".to_owned(),
        "state.publish".to_owned(),
    ]
}

/// Builds the canonical `owo-ctl` SemVer 2.0.0 `hello` request payload for `service_id = "maker"`.
#[must_use]
pub fn build_hello_params(version: String, pid: u32, capabilities: Vec<String>) -> HelloParams {
    HelloParams {
        protocol: PROTOCOL_NAME.to_owned(),
        protocol_version: PROTOCOL_VERSION,
        min_protocol_version: MIN_PROTOCOL_VERSION,
        spec_version: None,
        max_frame_bytes: MAX_FRAME_BYTES as u32,
        role: PeerRole::Product,
        client: ClientIdentity {
            service_id: Some(SERVICE_NAME.to_owned()),
            version,
            pid,
            instance_id: format!("{SERVICE_NAME}-{pid}"),
        },
        capabilities,
    }
}

/// Builds the complete `owo-ctl/v1` [`AbilityManifest`] for `service_id = "maker"`:
/// all 22 Maker/CAD commands, `maker.run.state` metadata-only event, and 5 `maker` UI surfaces.
#[must_use]
pub fn build_maker_ability_manifest() -> AbilityManifest {
    let tool_defs = all_service_tool_defs(false);
    let mut commands = Vec::with_capacity(MAKER_COMMAND_MAPPINGS.len());

    for &(cmd_name, wire_name) in &MAKER_COMMAND_MAPPINGS {
        let def = tool_defs.iter().find(|d| d.name == wire_name);
        let description = def
            .map(|d| d.description.clone())
            .unwrap_or_else(|| format!("Invoke {cmd_name} on OwO Maker."));
        let input_schema = def
            .and_then(|d| d.input_schema.as_object().cloned())
            .unwrap_or_else(default_object_schema_map);
        let (risk_tier, requires_approval) = command_risk_and_approval(cmd_name);
        commands.push(CommandSpec {
            name: cmd_name.to_owned(),
            description,
            input_schema: ensure_draft_2020_12_schema(input_schema),
            output_schema: command_output_schema(cmd_name),
            risk_tier,
            requires_approval,
            async_job: false,
            idempotent: false,
            deprecated: false,
            since_version: None,
        });
    }

    let events = vec![EventSpec {
        topic: "maker.run.state".to_owned(),
        description:
            "Metadata-only CAD/ECAD/Blender/DFM run state transition (<= 4 KiB, zero CAD blobs)."
                .to_owned(),
        payload_schema: Some(run_state_event_schema()),
    }];

    let surfaces = vec![
        SurfaceSpec {
            surface: "maker".to_owned(),
            path: None,
            title: "OwO Maker".to_owned(),
            description: "Local Apple Silicon MCAD, ECAD, Blender, and offline DFM workbench."
                .to_owned(),
            route_params: Vec::new(),
        },
        SurfaceSpec {
            surface: "maker".to_owned(),
            path: Some("health".to_owned()),
            title: "Toolchain Health".to_owned(),
            description: "Offline toolchain doctor status and daemon readiness.".to_owned(),
            route_params: Vec::new(),
        },
        SurfaceSpec {
            surface: "maker".to_owned(),
            path: Some("runs".to_owned()),
            title: "Recent Runs".to_owned(),
            description: "Recent local MCAD, ECAD, DFM, and Blender render runs.".to_owned(),
            route_params: Vec::new(),
        },
        SurfaceSpec {
            surface: "maker".to_owned(),
            path: Some("config".to_owned()),
            title: "Maker Config".to_owned(),
            description: "Validated local ~/.config/owo/maker.toml viewer and proposal staging."
                .to_owned(),
            route_params: Vec::new(),
        },
        SurfaceSpec {
            surface: "maker".to_owned(),
            path: Some("approvals".to_owned()),
            title: "Approvals".to_owned(),
            description: "Pillar 5 Micro-Approval Cards awaiting human 1-click confirmation."
                .to_owned(),
            route_params: Vec::new(),
        },
    ];

    AbilityManifest {
        commands,
        events,
        surfaces,
    }
}

fn command_risk_and_approval(cmd_name: &str) -> (RiskTier, bool) {
    match cmd_name {
        "maker.config_propose" => (RiskTier::Privileged, true),
        "maker.mcad_build"
        | "maker.ecad_check_drc"
        | "maker.ecad_export"
        | "maker.ecad_route"
        | "maker.blender_render"
        | "maker.fab_pack_pcbway"
        | "maker.fab_pack_bambu" => (RiskTier::Write, false),
        _ => (RiskTier::ReadOnly, false),
    }
}

fn ensure_draft_2020_12_schema(mut map: Map<String, Value>) -> Map<String, Value> {
    map.entry("$schema".to_owned()).or_insert_with(|| {
        Value::String("https://json-schema.org/draft/2020-12/schema".to_owned())
    });
    map.entry("type".to_owned())
        .or_insert_with(|| Value::String("object".to_owned()));
    map
}

fn default_object_schema_map() -> Map<String, Value> {
    let mut map = Map::new();
    map.insert(
        "$schema".to_owned(),
        Value::String("https://json-schema.org/draft/2020-12/schema".to_owned()),
    );
    map.insert("type".to_owned(), Value::String("object".to_owned()));
    map.insert("additionalProperties".to_owned(), Value::Bool(false));
    map.insert("properties".to_owned(), Value::Object(Map::new()));
    map
}

fn command_output_schema(cmd_name: &str) -> Map<String, Value> {
    let schema = match cmd_name {
        "maker.version" => json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "required": ["binary", "service", "version", "local_only"],
            "properties": {
                "binary": { "type": "string" },
                "service": { "type": "string" },
                "version": { "type": "string" },
                "local_only": { "type": "boolean" }
            }
        }),
        "maker.health" => json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "required": ["status", "service", "version", "uptime_secs", "details"],
            "properties": {
                "status": { "type": "string" },
                "service": { "type": "string" },
                "version": { "type": "string" },
                "uptime_secs": { "type": "integer", "minimum": 0 },
                "details": { "type": "object" }
            }
        }),
        "maker.doctor" => json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "required": ["binary", "version", "local_only", "toolchains"],
            "properties": {
                "binary": { "type": "string" },
                "version": { "type": "string" },
                "local_only": { "type": "boolean" },
                "toolchains": { "type": "object" }
            }
        }),
        "maker.dfm_gates" => json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "required": ["local_only", "allow_cloud_upload", "gates_path", "mode", "passed"],
            "properties": {
                "local_only": { "type": "boolean" },
                "allow_cloud_upload": { "type": "boolean" },
                "gates_path": { "type": "string" },
                "mode": { "type": "string" },
                "passed": { "type": "boolean" },
                "open_blocking_count": { "type": "integer", "minimum": 0 }
            }
        }),
        "maker.config_get" => json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "required": ["exists", "config_path", "config"],
            "properties": {
                "exists": { "type": "boolean" },
                "config_path": { "type": "string" },
                "config": { "type": "object" }
            }
        }),
        "maker.approvals_list" => json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "required": ["pending_count", "approvals"],
            "properties": {
                "pending_count": { "type": "integer", "minimum": 0 },
                "approvals": { "type": "array" }
            }
        }),
        "maker.runs_list" => json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "required": ["count", "runs"],
            "properties": {
                "count": { "type": "integer", "minimum": 0 },
                "runs": { "type": "array" }
            }
        }),
        _ => json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "additionalProperties": true
        }),
    };
    schema
        .as_object()
        .cloned()
        .unwrap_or_else(default_object_schema_map)
}

fn run_state_event_schema() -> Map<String, Value> {
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "additionalProperties": false,
        "required": ["wire_tool", "command", "category", "state", "summary", "timestamp_unix"],
        "properties": {
            "wire_tool": { "type": "string", "minLength": 1, "maxLength": 64 },
            "command": { "type": "string", "minLength": 1, "maxLength": 64 },
            "category": { "type": "string", "enum": ["mcad", "ecad", "dfm", "render"] },
            "state": { "type": "string", "enum": ["running", "ok", "error", "pending_approval"] },
            "summary": { "type": "string", "maxLength": 512 },
            "timestamp_unix": { "type": "integer", "minimum": 0 }
        }
    })
    .as_object()
    .cloned()
    .unwrap_or_else(default_object_schema_map)
}

/// Configuration for the background `owo-ctl/v1` daemon client.
#[derive(Debug, Clone)]
pub struct CtlDaemonConfig {
    /// Path to `owod.sock` (resolved via `owo_ctl::resolve_socket_path()` by default).
    pub owod_socket_path: PathBuf,
    /// Optional local `control.sock` path advertised as `direct_socket_path` if `<= 103` B.
    pub direct_socket_path: Option<PathBuf>,
    /// Periodic `health.report` cadence (default `15 s`).
    pub health_interval: Duration,
    /// Reconnect jittered exponential backoff configuration (`250 ms..10 s`).
    pub backoff: BackoffConfig,
    /// Fail-closed peer authentication policy when connecting to `owod.sock`.
    pub peer_auth_policy: PeerAuthPolicy,
    /// Pillar 5 single-use `approval_token` store shared with `command.invoke`.
    pub approval_tokens: Arc<ApprovalTokenStore>,
    /// Coalesce/debounce window for rapid `state.publish` transitions.
    pub state_debounce: Duration,
    /// Unified `owod` approvals directory (`<owod_runtime_dir>/approvals/`) activated while
    /// connected to `owod.sock` (`None` disables unified routing and keeps local fallback).
    pub unified_approvals_dir: Option<PathBuf>,
}

impl CtlDaemonConfig {
    /// Creates a new configuration with standard production defaults.
    #[must_use]
    pub fn new(
        owod_socket_path: PathBuf,
        direct_socket_path: Option<PathBuf>,
        approvals_dir: Option<PathBuf>,
    ) -> Self {
        let unified_approvals_dir = owod_socket_path.parent().map(|p| p.join("approvals"));
        Self {
            owod_socket_path,
            direct_socket_path,
            health_interval: DEFAULT_HEALTH_REPORT_INTERVAL,
            backoff: BackoffConfig::default(),
            peer_auth_policy: default_peer_auth_policy(),
            approval_tokens: Arc::new(ApprovalTokenStore::new(
                Duration::from_secs(crate::security::DEFAULT_APPROVAL_TOKEN_TTL_SECS),
                approvals_dir,
            )),
            state_debounce: DEFAULT_STATE_DEBOUNCE,
            unified_approvals_dir,
        }
    }
}

/// Shared runtime state observed by the CLI serve loop, local config watcher, and tests.
#[derive(Debug)]
pub struct CtlDaemonState {
    shutdown: AtomicBool,
    security_halted: AtomicBool,
    security_diagnostic: Mutex<Option<String>>,
    draining: AtomicBool,
    sleeping: AtomicBool,
    last_activity_ms: AtomicU64,
    current_theme: Mutex<Option<ThemePreset>>,
    last_hashes: Mutex<HashMap<String, String>>,
    config_reload_count: AtomicUsize,
    theme_update_count: AtomicUsize,
    negotiated_session: Mutex<Option<(String, Vec<String>)>>,
    version_mismatch_diagnostic: Mutex<Option<String>>,
}

impl Default for CtlDaemonState {
    fn default() -> Self {
        Self::new()
    }
}

impl CtlDaemonState {
    /// Creates a new daemon state container.
    #[must_use]
    pub fn new() -> Self {
        Self {
            shutdown: AtomicBool::new(false),
            security_halted: AtomicBool::new(false),
            security_diagnostic: Mutex::new(None),
            draining: AtomicBool::new(false),
            sleeping: AtomicBool::new(false),
            last_activity_ms: AtomicU64::new(now_unix_ms()),
            current_theme: Mutex::new(None),
            last_hashes: Mutex::new(HashMap::new()),
            config_reload_count: AtomicUsize::new(0),
            theme_update_count: AtomicUsize::new(0),
            negotiated_session: Mutex::new(None),
            version_mismatch_diagnostic: Mutex::new(None),
        }
    }

    /// Marks the daemon as entering idle sleep / shutdown so `state.publish` emits `sleeping`.
    pub fn mark_sleeping(&self) {
        self.sleeping.store(true, Ordering::SeqCst);
    }

    /// Returns `true` when the daemon is draining or entering idle sleep.
    #[must_use]
    pub fn is_sleeping(&self) -> bool {
        self.sleeping.load(Ordering::SeqCst) || self.draining.load(Ordering::SeqCst)
    }

    /// Returns `true` if `(key, blake3)` is already recorded in the echo-suppression table.
    #[must_use]
    pub fn has_recorded_hash(&self, key: &str, blake3: &str) -> bool {
        self.last_hashes
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(key)
            .is_some_and(|prev| prev == blake3)
    }

    /// Requests graceful shutdown of background daemon threads.
    pub fn request_shutdown(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
    }

    /// Returns a reference to the shared shutdown flag for shutdown-aware RPC handlers.
    #[must_use]
    pub fn shutdown_flag(&self) -> &AtomicBool {
        &self.shutdown
    }

    /// Records client or control-plane activity to reset the `--idle-timeout-secs` clock.
    pub fn touch_activity(&self) {
        self.last_activity_ms.store(now_unix_ms(), Ordering::SeqCst);
    }

    /// Returns the duration elapsed since the most recent `control.sock` or `owod.sock` activity.
    #[must_use]
    pub fn idle_duration(&self) -> Duration {
        let last = self.last_activity_ms.load(Ordering::SeqCst);
        Duration::from_millis(now_unix_ms().saturating_sub(last))
    }

    /// Returns `true` when shutdown has been requested (e.g., via `update.drain`).
    #[must_use]
    pub fn is_shutdown_requested(&self) -> bool {
        self.shutdown.load(Ordering::SeqCst)
    }

    /// Returns `true` when the client transitioned to fail-closed `SecurityHalted`.
    #[must_use]
    pub fn is_security_halted(&self) -> bool {
        self.security_halted.load(Ordering::SeqCst)
    }

    /// Returns the single plain-English diagnostic emitted when `SecurityHalted`, if any.
    #[must_use]
    pub fn security_diagnostic(&self) -> Option<String> {
        self.security_diagnostic
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Returns the currently applied theme preset, if any.
    #[must_use]
    pub fn current_theme(&self) -> Option<ThemePreset> {
        *self
            .current_theme
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Returns the number of non-echo-suppressed config reloads observed.
    #[must_use]
    pub fn config_reload_count(&self) -> usize {
        self.config_reload_count.load(Ordering::SeqCst)
    }

    /// Returns the number of non-echo-suppressed theme updates observed.
    #[must_use]
    pub fn theme_update_count(&self) -> usize {
        self.theme_update_count.load(Ordering::SeqCst)
    }

    /// Returns the `owo-ctl` SemVer 2.0.0 version negotiated for the active `owod` session.
    #[must_use]
    pub fn negotiated_protocol_semver(&self) -> Option<String> {
        self.negotiated_session
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
            .map(|(semver, _)| semver.clone())
    }

    /// Returns the server capabilities advertised by `owod` in `hello` for the active session.
    #[must_use]
    pub fn server_capabilities(&self) -> Vec<String> {
        self.negotiated_session
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
            .map(|(_, caps)| caps.clone())
            .unwrap_or_default()
    }

    /// Returns the latest plain-English `UNSUPPORTED_VERSION` diagnostic, if any.
    #[must_use]
    pub fn version_mismatch_diagnostic(&self) -> Option<String> {
        self.version_mismatch_diagnostic
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    fn record_session_negotiation(
        &self,
        negotiated_semver: String,
        server_capabilities: Vec<String>,
    ) {
        *self
            .negotiated_session
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) =
            Some((negotiated_semver, server_capabilities));
        *self
            .version_mismatch_diagnostic
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
    }

    fn clear_session_negotiation(&self) {
        *self
            .negotiated_session
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
    }

    fn record_version_mismatch_diagnostic(&self, diagnostic: String) {
        let bounded = truncate_utf8(&diagnostic, 512);
        let mut slot = self
            .version_mismatch_diagnostic
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if slot.as_deref() != Some(bounded.as_str()) {
            *slot = Some(bounded.clone());
            let _ = writeln!(std::io::stderr(), "{bounded}");
        }
    }

    /// Records a `(file, blake3)` digest for echo suppression.
    /// Returns `true` if this is a NEW digest (caller should apply/reload), or `false` if duplicate.
    pub fn check_and_record_hash(&self, key: &str, blake3: &str) -> bool {
        let mut map = self
            .last_hashes
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if map.get(key).is_some_and(|prev| prev == blake3) {
            return false;
        }
        map.insert(key.to_owned(), blake3.to_owned());
        true
    }

    /// Attempts to reload `maker.toml` if its BLAKE3 digest differs from the last applied digest.
    /// Only records the hash and increments `config_reload_count` when `load_from_path` succeeds.
    pub fn reload_maker_config_if_changed(
        &self,
        config_path: &Path,
        explicit_blake3: Option<&str>,
    ) -> bool {
        let digest = match explicit_blake3 {
            Some(hash) => hash.to_owned(),
            None => match read_bounded_file_bytes(config_path, MAX_LOCAL_CONFIG_BYTES) {
                Some(bytes) => blake3_hex(&bytes),
                None => return false,
            },
        };
        {
            let map = self
                .last_hashes
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if map.get("maker.toml").is_some_and(|prev| prev == &digest) {
                return false;
            }
        }
        if load_from_path(config_path).is_err() {
            return false;
        }
        if !self.check_and_record_hash("maker.toml", &digest) {
            return false;
        }
        self.config_reload_count.fetch_add(1, Ordering::SeqCst);
        true
    }

    fn apply_theme(&self, params: &ThemeSetParams) -> bool {
        if let Some(ref digest) = params.blake3
            && !self.check_and_record_hash("theme", digest)
        {
            return false;
        }
        let mut theme = self
            .current_theme
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *theme = Some(params.preset);
        drop(theme);
        self.theme_update_count.fetch_add(1, Ordering::SeqCst);
        true
    }

    fn mark_security_halted(&self, diagnostic: String) {
        if !self.security_halted.swap(true, Ordering::SeqCst) {
            let mut slot = self
                .security_diagnostic
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *slot = Some(diagnostic.clone());
            let _ = writeln!(std::io::stderr(), "{diagnostic}");
        }
    }
}

/// Handle to a running background `owo-ctl/v1` daemon client thread and optional local config watcher.
pub struct CtlDaemonHandle {
    state: Arc<CtlDaemonState>,
    ctl_thread: Option<JoinHandle<()>>,
    config_watcher_thread: Option<JoinHandle<()>>,
}

impl CtlDaemonHandle {
    /// Returns a shared reference to the observable [`CtlDaemonState`].
    #[must_use]
    pub fn state(&self) -> Arc<CtlDaemonState> {
        Arc::clone(&self.state)
    }

    /// Signals shutdown and joins all background threads cleanly.
    pub fn shutdown_and_join(mut self) {
        self.state.request_shutdown();
        if let Some(handle) = self.ctl_thread.take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.config_watcher_thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for CtlDaemonHandle {
    fn drop(&mut self) {
        self.state.request_shutdown();
    }
}

/// Spawns the `QOS_CLASS_UTILITY` `owo-ctl/v1` `owod.sock` client thread and standalone local
/// `kqueue` `maker.toml` watcher thread (Pillar 1).
#[must_use]
pub fn spawn_ctl_daemon<B>(
    service: Arc<MakerService<B>>,
    config: CtlDaemonConfig,
) -> CtlDaemonHandle
where
    B: CadToolBackend + Send + Sync + 'static,
{
    let state = Arc::new(CtlDaemonState::new());

    let ctl_state = Arc::clone(&state);
    let ctl_service = Arc::clone(&service);
    let ctl_thread = thread::spawn(move || {
        set_current_thread_utility_qos();
        run_ctl_reconnect_loop_ref(ctl_service.as_ref(), config, ctl_state);
    });

    let watcher_state = Arc::clone(&state);
    let config_path = service.config().maker_config_path.clone();
    let config_watcher_thread = thread::spawn(move || {
        set_current_thread_utility_qos();
        run_local_config_watcher(config_path, watcher_state);
    });

    CtlDaemonHandle {
        state,
        ctl_thread: Some(ctl_thread),
        config_watcher_thread: Some(config_watcher_thread),
    }
}

/// Runs the `QOS_CLASS_UTILITY` `owo-ctl/v1` reconnect loop against a borrowed [`MakerService`],
/// suitable for running inside `std::thread::scope` without requiring `'static`.
pub fn run_ctl_reconnect_loop_ref<B>(
    service: &MakerService<B>,
    config: CtlDaemonConfig,
    state: Arc<CtlDaemonState>,
) where
    B: CadToolBackend + Sync,
{
    set_current_thread_utility_qos();
    let seed = u64::from(std::process::id()) ^ now_unix_ms();
    let mut machine = ReconnectMachine::new(config.backoff, seed);
    let mut dir_watcher = config
        .owod_socket_path
        .parent()
        .and_then(|parent| DirWatcher::new(parent).ok());

    while !state.is_shutdown_requested() {
        // When `owod.sock` does not exist yet and `DirWatcher` is active, sleep passively on
        // `EVFILT_VNODE` (1 s wake for shutdown check) so idle CPU stays at 0%.
        if !config.owod_socket_path.exists()
            && let Some(ref mut watcher) = dir_watcher
        {
            while !state.is_shutdown_requested() && !config.owod_socket_path.exists() {
                let _ = watcher.wait_change(Duration::from_millis(1_000));
            }
            if state.is_shutdown_requested() {
                return;
            }
        }

        machine.on_connect_start();
        match CtlClient::connect_with_policy(
            &config.owod_socket_path,
            Duration::from_millis(owo_ctl::HANDSHAKE_TIMEOUT_MS),
            &config.peer_auth_policy,
        ) {
            Ok(client) => {
                machine.on_transport_connected();
                match run_connected_session(client, service, &config, &state, &mut machine) {
                    Ok(SessionExit::Shutdown) => return,
                    Ok(SessionExit::FastReconnect(delay)) => {
                        sleep_interruptible(delay, &state);
                        continue;
                    }
                    Ok(SessionExit::Disconnected) => {
                        let _ = machine.on_failure();
                    }
                    Err(err) if is_security_halt_error(&err) => {
                        state.mark_security_halted(format!(
                            "owo-maker owo-ctl halted fail-closed on security violation: {err}"
                        ));
                        return;
                    }
                    Err(err) => {
                        if let Some(diagnostic) = extract_unsupported_version_diagnostic(&err) {
                            state.record_version_mismatch_diagnostic(diagnostic);
                        }
                        let _ = machine.on_failure();
                    }
                }
            }
            Err(err) if is_security_halt_error(&err) => {
                state.mark_security_halted(format!(
                    "owo-maker owo-ctl halted fail-closed on security violation: {err}"
                ));
                return;
            }
            Err(_) => {
                let _ = machine.on_failure();
            }
        }

        if state.is_shutdown_requested() {
            return;
        }

        // Refresh DirWatcher if parent directory was created after startup.
        if dir_watcher.is_none()
            && let Some(parent) = config.owod_socket_path.parent()
        {
            dir_watcher = DirWatcher::new(parent).ok();
        }

        wait_backoff_interruptible(&mut machine, dir_watcher.as_mut(), &state);
    }
}

fn wait_backoff_interruptible(
    machine: &mut ReconnectMachine,
    mut watcher: Option<&mut DirWatcher>,
    state: &CtlDaemonState,
) {
    let total_delay = match machine.state() {
        owo_ctl::ReconnectState::WaitingBackoff { delay, .. } => delay,
        _ => return,
    };
    let deadline = Instant::now() + total_delay;
    let slice = Duration::from_millis(50);

    while !state.is_shutdown_requested() {
        let now = Instant::now();
        if now >= deadline {
            machine.on_dir_event();
            return;
        }
        let step = deadline.saturating_duration_since(now).min(slice);
        if let Some(ref mut w) = watcher {
            match w.wait_change(step) {
                Ok(true) => {
                    machine.on_dir_event();
                    return;
                }
                Ok(false) => {}
                Err(_) => {
                    thread::sleep(step);
                }
            }
        } else {
            thread::sleep(step);
        }
    }
}

fn sleep_interruptible(total: Duration, state: &CtlDaemonState) {
    let deadline = Instant::now() + total;
    let slice = Duration::from_millis(25);
    while !state.is_shutdown_requested() {
        let now = Instant::now();
        if now >= deadline {
            return;
        }
        thread::sleep(deadline.saturating_duration_since(now).min(slice));
    }
}

fn is_security_halt_error(err: &CtlError) -> bool {
    matches!(
        err,
        CtlError::InsecurePermissions { .. }
            | CtlError::SymlinkRefused(_)
            | CtlError::PeerUidMismatch { .. }
            | CtlError::PeerAuth(_)
            | CtlError::PtyAncestryDenied(_)
    )
}

fn format_unsupported_version_data(data: &UnsupportedVersionData) -> String {
    format!(
        "owo-maker owo-ctl protocol version mismatch: client {} is incompatible with server {}..={} (run '{}')",
        data.client_version, data.server_min_version, data.server_version, data.upgrade_cmd
    )
}

fn extract_unsupported_version_diagnostic(err: &CtlError) -> Option<String> {
    match err {
        CtlError::UnsupportedVersion(data) => Some(format_unsupported_version_data(data)),
        CtlError::Remote(obj) if obj.code == ErrorCode::UnsupportedVersion => {
            if let Some(ref data_map) = obj.data
                && let Ok(parsed) = serde_json::from_value::<UnsupportedVersionData>(Value::Object(
                    data_map.clone(),
                ))
            {
                return Some(format_unsupported_version_data(&parsed));
            }
            Some(format!(
                "owo-maker owo-ctl protocol version mismatch: {}",
                obj.message
            ))
        }
        _ => None,
    }
}

struct NegotiationResetGuard<'a, B: CadToolBackend> {
    state: &'a CtlDaemonState,
    service: &'a MakerService<B>,
}

impl<B: CadToolBackend> Drop for NegotiationResetGuard<'_, B> {
    fn drop(&mut self) {
        self.service.set_negotiated_protocol_semver(None);
        self.state.clear_session_negotiation();
    }
}

enum SessionExit {
    Shutdown,
    FastReconnect(Duration),
    Disconnected,
}

fn write_frame_nonblocking(
    writer: &mut std::os::unix::net::UnixStream,
    envelope: &Envelope,
    max_frame_bytes: usize,
    timeout: Duration,
) -> Result<(), CtlError> {
    let bytes = encode_frame(envelope, max_frame_bytes)?;
    let deadline = Instant::now() + timeout;
    let mut written = 0usize;
    while written < bytes.len() {
        match writer.write(&bytes[written..]) {
            Ok(0) => {
                return Err(CtlError::InvalidFrame(
                    "unexpected zero-byte write on owo-ctl stream".into(),
                ));
            }
            Ok(n) => written += n,
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) if err.kind() == ErrorKind::WouldBlock => {
                let now = Instant::now();
                if now >= deadline {
                    return Err(CtlError::Timeout(
                        "timed out waiting for owo-ctl stream writability".into(),
                    ));
                }
                let remaining = deadline.saturating_duration_since(now);
                let ready = wait_ready(writer.as_raw_fd(), PollInterest::Writable, remaining)?;
                if ready.hangup && !ready.writable {
                    return Err(CtlError::io(
                        "write_frame_nonblocking hangup",
                        std::io::Error::from(ErrorKind::BrokenPipe),
                    ));
                }
            }
            Err(err) => return Err(CtlError::io("write_frame_nonblocking", err)),
        }
    }
    Ok(())
}

struct SessionBrokerState {
    next_req_id: u64,
    pending_config_gets: HashMap<u64, (bool, Option<String>)>,
}

impl SessionBrokerState {
    fn new() -> Self {
        Self {
            next_req_id: 1_000,
            pending_config_gets: HashMap::new(),
        }
    }

    fn alloc_req_id(&mut self) -> u64 {
        let id = self.next_req_id;
        self.next_req_id = self.next_req_id.saturating_add(1);
        id
    }

    fn has_inflight_blake3(&self, blake3: &str) -> bool {
        self.pending_config_gets
            .values()
            .any(|(_, expected)| expected.as_deref() == Some(blake3))
    }

    fn send_subscribe(&mut self, tx: &mpsc::SyncSender<Envelope>) {
        let params = EventSubscribeParams {
            topics: vec!["config.maker.changed".to_owned()],
        };
        if let Ok(map) = struct_to_map(&params) {
            let id = self.alloc_req_id();
            let _ = tx.try_send(Envelope::Req {
                id,
                method: "event.subscribe".to_owned(),
                params: map,
            });
        }
    }

    fn send_config_get(
        &mut self,
        tx: &mpsc::SyncSender<Envelope>,
        is_initial: bool,
        expected_blake3: Option<String>,
    ) {
        let params = ConfigGetParams {
            file: "maker.toml".to_owned(),
        };
        if let Ok(map) = struct_to_map(&params) {
            let id = self.alloc_req_id();
            if tx
                .try_send(Envelope::Req {
                    id,
                    method: "config.get".to_owned(),
                    params: map,
                })
                .is_ok()
            {
                self.pending_config_gets
                    .insert(id, (is_initial, expected_blake3));
            }
        }
    }
}

fn build_state_publish_envelope<B: CadToolBackend>(
    service: &MakerService<B>,
    sleeping: bool,
) -> Option<Envelope> {
    let snapshot = service.build_live_state_snapshot(sleeping);
    let params = snapshot.to_state_publish_params();
    if params.validate().is_err() {
        return None;
    }
    let map = struct_to_map(&params).ok()?;
    Some(Envelope::Notify {
        method: "state.publish".to_owned(),
        seq: None,
        ts_ms: Some(now_unix_ms()),
        params: map,
    })
}

fn run_connected_session<B>(
    mut client: CtlClient<std::os::unix::net::UnixStream>,
    service: &MakerService<B>,
    config: &CtlDaemonConfig,
    state: &Arc<CtlDaemonState>,
    machine: &mut ReconnectMachine,
) -> Result<SessionExit, CtlError>
where
    B: CadToolBackend + Sync,
{
    let pid = std::process::id();
    let version = service.config().service_version.clone();
    let capabilities = maker_capabilities();

    let hello = build_hello_params(version.clone(), pid, capabilities.clone());
    let hello_res = client.handshake(&hello)?;
    let max_frame_bytes = (hello_res.max_frame_bytes as usize).min(MAX_FRAME_BYTES);
    let negotiated_semver = hello_res.negotiated_protocol_version.to_string();
    service.set_negotiated_protocol_semver(Some(negotiated_semver.clone()));
    state.record_session_negotiation(negotiated_semver, hello_res.capabilities.clone());
    let _negotiation_guard = NegotiationResetGuard { state, service };

    // Apply initial theme snapshot from owod.
    {
        let mut theme = state
            .current_theme
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *theme = Some(hello_res.snapshot.theme_preset);
    }

    let direct_socket_path = config
        .direct_socket_path
        .as_ref()
        .and_then(|p| p.to_str())
        .filter(|s| !s.is_empty() && s.len() <= MAX_SUN_PATH_BYTES)
        .map(str::to_owned);

    let register = RegisterParams {
        service_id: SERVICE_NAME.to_owned(),
        version: version.clone(),
        pid,
        direct_socket_path,
        capabilities,
        abilities: build_maker_ability_manifest(),
    };
    register.validate()?;
    let reg_params = struct_to_map(&register)?;
    let _reg_res = client.call("register", reg_params)?;
    machine.on_handshake_complete();

    let peer_audit_token = client.peer().audit_token;
    let stream = client.into_inner();
    let split = SplitStream::split(stream)?;
    split
        .reader
        .set_nonblocking(true)
        .map_err(|err| CtlError::io("reader set_nonblocking", err))?;

    let (tx, rx) = mpsc::sync_channel::<Envelope>(OUTBOUND_QUEUE_CAP);
    let writer_dead = Arc::new(AtomicBool::new(false));
    let writer_dead_flag = Arc::clone(&writer_dead);
    let mut writer_stream = split.writer;
    let write_timeout = Duration::from_millis(owo_ctl::WRITE_TIMEOUT_MS);

    let exit_reason = thread::scope(|scope| {
        let writer_handle = scope.spawn(move || {
            set_current_thread_utility_qos();
            while let Ok(env) = rx.recv() {
                if write_frame_nonblocking(&mut writer_stream, &env, max_frame_bytes, write_timeout)
                    .is_err()
                {
                    writer_dead_flag.store(true, Ordering::SeqCst);
                    break;
                }
            }
        });

        // Attach unified `owod` approval store backend while connected to `owod.sock`.
        if let Some(ref unified_dir) = config.unified_approvals_dir {
            let backend = Arc::new(OwodApprovalBackend::new(unified_dir.clone()));
            service.set_unified_approval_backend(Some(backend));
        }

        // Attach metadata-only event sink for `maker.run.state` emissions.
        let event_tx = tx.clone();
        service.set_run_event_sink(Some(Arc::new(move |ev: MakerRunStateEvent| {
            if let Some(env) = build_run_state_event_envelope(&ev) {
                let _ = event_tx.try_send(env);
            }
        })));

        let mut broker = SessionBrokerState::new();
        broker.send_subscribe(&tx);
        broker.send_config_get(&tx, true, None);

        // Emit initial health.report, update.readiness, and state.publish immediately after registration.
        let mut last_health_sent = Instant::now();
        let mut last_busy = service.active_jobs().is_busy();
        let mut last_draining = state.draining.load(Ordering::SeqCst);
        let mut last_published_rev = service.state_revision();
        let mut last_published_sleeping = state.is_sleeping();
        let mut last_state_published_at = Instant::now();
        let _ = tx.try_send(build_health_report_envelope(service));
        let _ = tx.try_send(build_readiness_envelope(service, last_draining));
        if let Some(env) = build_state_publish_envelope(service, last_published_sleeping) {
            let _ = tx.try_send(env);
        }

        let inflight = Arc::new(AtomicUsize::new(0));
        let mut decoder = FrameDecoder::new(max_frame_bytes);
        let mut reader = split.reader;
        let mut read_buf = [0u8; 8192];
        let mut exit_reason = SessionExit::Disconnected;

        while !state.is_shutdown_requested() && !writer_dead.load(Ordering::SeqCst) {
            let now_busy = service.active_jobs().is_busy();
            let now_draining = state.draining.load(Ordering::SeqCst);
            if now_busy != last_busy || now_draining != last_draining {
                last_busy = now_busy;
                last_draining = now_draining;
                let _ = tx.try_send(build_readiness_envelope(service, now_draining));
                let _ = tx.try_send(build_health_report_envelope(service));
                last_health_sent = Instant::now();
            } else if last_health_sent.elapsed() >= config.health_interval {
                let _ = tx.try_send(build_health_report_envelope(service));
                last_health_sent = Instant::now();
            }

            let cur_rev = service.state_revision();
            let cur_sleeping = state.is_sleeping();
            let sleeping_changed = cur_sleeping != last_published_sleeping;
            let state_dirty = cur_rev != last_published_rev;
            if sleeping_changed
                || (state_dirty && last_state_published_at.elapsed() >= config.state_debounce)
            {
                let sent = match build_state_publish_envelope(service, cur_sleeping) {
                    Some(env) => tx.try_send(env).is_ok(),
                    None => true,
                };
                if sent {
                    last_published_rev = cur_rev;
                    last_published_sleeping = cur_sleeping;
                    last_state_published_at = Instant::now();
                }
            }

            let debounce_remaining = if cur_rev != last_published_rev {
                config
                    .state_debounce
                    .saturating_sub(last_state_published_at.elapsed())
            } else {
                Duration::from_millis(50)
            };
            let poll_timeout = config
                .health_interval
                .saturating_sub(last_health_sent.elapsed())
                .min(debounce_remaining)
                .min(Duration::from_millis(50));
            let ready = match wait_ready(reader.as_raw_fd(), PollInterest::Readable, poll_timeout) {
                Ok(r) => r,
                Err(_) => {
                    exit_reason = SessionExit::Disconnected;
                    break;
                }
            };

            if !ready.readable && !ready.hangup {
                continue;
            }

            let mut eof = false;
            loop {
                match reader.read(&mut read_buf) {
                    Ok(0) => {
                        eof = true;
                        break;
                    }
                    Ok(n) => {
                        if decoder.push(&read_buf[..n]).is_err() {
                            eof = true;
                            break;
                        }
                    }
                    Err(err) if err.kind() == ErrorKind::WouldBlock => break,
                    Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                    Err(_) => {
                        eof = true;
                        break;
                    }
                }
            }

            let mut should_break = false;
            loop {
                match decoder.next_frame() {
                    Ok(Some(env)) => {
                        if let Some(reason) = handle_inbound_envelope(
                            scope,
                            env,
                            service,
                            config,
                            state,
                            &tx,
                            &inflight,
                            &mut broker,
                            peer_audit_token,
                            max_frame_bytes,
                        ) {
                            exit_reason = reason;
                            should_break = true;
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(_) => {
                        exit_reason = SessionExit::Disconnected;
                        should_break = true;
                        break;
                    }
                }
            }

            if should_break || eof || ready.hangup {
                break;
            }
        }

        if state.is_sleeping()
            && !last_published_sleeping
            && !writer_dead.load(Ordering::SeqCst)
            && let Some(env) = build_state_publish_envelope(service, true)
        {
            let _ = tx.try_send(env);
        }

        if state.is_shutdown_requested() {
            exit_reason = SessionExit::Shutdown;
        }

        service.set_run_event_sink(None);
        service.set_unified_approval_backend(None);
        service.clear_brokered_config();
        drop(tx);
        let _ = writer_handle.join();
        exit_reason
    });

    Ok(exit_reason)
}

#[allow(clippy::too_many_arguments)]
fn handle_inbound_envelope<'scope, 'env, B>(
    scope: &'scope thread::Scope<'scope, 'env>,
    env: Envelope,
    service: &'env MakerService<B>,
    config: &'env CtlDaemonConfig,
    state: &'env Arc<CtlDaemonState>,
    tx: &mpsc::SyncSender<Envelope>,
    inflight: &Arc<AtomicUsize>,
    broker: &mut SessionBrokerState,
    peer_audit_token: AuditToken,
    max_frame_bytes: usize,
) -> Option<SessionExit>
where
    B: CadToolBackend + Sync + 'env,
{
    match env {
        Envelope::Ping { ts_ms } => try_send_or_disconnect(tx, Envelope::Pong { ts_ms }),
        Envelope::Pong { .. } => None,
        Envelope::ResOk { id, result } => {
            handle_inbound_res_ok(id, result, service, state, broker);
            None
        }
        Envelope::ResErr { id, error } => {
            handle_inbound_res_err(id, error, service, broker);
            None
        }
        Envelope::Req { id, method, params } => handle_inbound_request(
            scope,
            id,
            &method,
            params,
            service,
            config,
            state,
            tx,
            inflight,
            peer_audit_token,
            max_frame_bytes,
        ),
        Envelope::Notify { method, params, .. } => {
            handle_inbound_notify(&method, params, service, state, tx, broker)
        }
        _ => None,
    }
}

fn handle_inbound_res_ok<B: CadToolBackend>(
    id: u64,
    result: Map<String, Value>,
    service: &MakerService<B>,
    state: &Arc<CtlDaemonState>,
    broker: &mut SessionBrokerState,
) {
    if let Some((is_initial, _)) = broker.pending_config_gets.remove(&id) {
        match serde_json::from_value::<ConfigGetResult>(Value::Object(result)) {
            Ok(parsed) => {
                if let Err(err) = parsed.validate() {
                    service.record_brokered_config_error(format!(
                        "invalid config.get response from owod: {err}"
                    ));
                    return;
                }
                if parsed.file != "maker.toml" {
                    return;
                }
                if let Ok(applied) =
                    service.apply_brokered_config(&parsed.config, &parsed.blake3, parsed.generation)
                {
                    let is_new = state.check_and_record_hash("maker.toml", &parsed.blake3);
                    if applied && !is_initial && is_new {
                        state.config_reload_count.fetch_add(1, Ordering::SeqCst);
                    }
                }
            }
            Err(err) => {
                service.record_brokered_config_error(format!(
                    "failed decoding config.get response: {err}"
                ));
            }
        }
    }
}

fn handle_inbound_res_err<B: CadToolBackend>(
    id: u64,
    error: ErrorObject,
    service: &MakerService<B>,
    broker: &mut SessionBrokerState,
) {
    if broker.pending_config_gets.remove(&id).is_some() && error.code != ErrorCode::MethodNotFound {
        service.record_brokered_config_error(format!(
            "owod config.get failed ({:?}): {}",
            error.code, error.message
        ));
    }
}

fn try_send_or_disconnect(tx: &mpsc::SyncSender<Envelope>, env: Envelope) -> Option<SessionExit> {
    if tx.try_send(env).is_err() {
        Some(SessionExit::Disconnected)
    } else {
        None
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_inbound_request<'scope, 'env, B>(
    scope: &'scope thread::Scope<'scope, 'env>,
    id: u64,
    method: &str,
    params: Map<String, Value>,
    service: &'env MakerService<B>,
    config: &'env CtlDaemonConfig,
    state: &'env Arc<CtlDaemonState>,
    tx: &mpsc::SyncSender<Envelope>,
    inflight: &Arc<AtomicUsize>,
    peer_audit_token: AuditToken,
    max_frame_bytes: usize,
) -> Option<SessionExit>
where
    B: CadToolBackend + Sync + 'env,
{
    match method {
        "command.invoke" => {
            state.touch_activity();
            let prev = inflight.fetch_add(1, Ordering::SeqCst);
            if prev >= MAX_INFLIGHT_REQUESTS {
                inflight.fetch_sub(1, Ordering::SeqCst);
                return try_send_or_disconnect(
                    tx,
                    Envelope::ResErr {
                        id,
                        error: ErrorObject::new(
                            ErrorCode::TooManyInflight,
                            format!(
                                "maximum concurrent command.invoke limit ({MAX_INFLIGHT_REQUESTS}) reached"
                            ),
                        )
                        .with_retryable(true),
                    },
                );
            }

            let tokens = Arc::clone(&config.approval_tokens);
            let tx_worker = tx.clone();
            let inflight_worker = Arc::clone(inflight);
            scope.spawn(move || {
                let response = execute_command_invoke(
                    id,
                    params,
                    service,
                    &tokens,
                    peer_audit_token,
                    max_frame_bytes,
                );
                let _ = tx_worker.send(response);
                inflight_worker.fetch_sub(1, Ordering::SeqCst);
            });
            None
        }
        "theme.set" => match serde_json::from_value::<ThemeSetParams>(Value::Object(params)) {
            Ok(parsed) => {
                if let Err(err) = parsed.validate() {
                    return try_send_or_disconnect(
                        tx,
                        Envelope::ResErr {
                            id,
                            error: err.to_error_object(),
                        },
                    );
                }
                let _ = state.apply_theme(&parsed);
                let res = ThemeSetResult {
                    preset: parsed.preset,
                    generation: parsed.generation.unwrap_or(1).max(1),
                    blake3: parsed.blake3,
                    notified_services: vec![SERVICE_NAME.to_owned()],
                };
                send_struct_ok(tx, id, &res)
            }
            Err(err) => try_send_or_disconnect(
                tx,
                Envelope::ResErr {
                    id,
                    error: ErrorObject::new(
                        ErrorCode::InvalidParams,
                        format!("invalid theme.set params: {err}"),
                    ),
                },
            ),
        },
        "update.prepare" => {
            match serde_json::from_value::<UpdatePrepareParams>(Value::Object(params)) {
                Ok(parsed) => {
                    if let Err(err) = parsed.validate() {
                        return try_send_or_disconnect(
                            tx,
                            Envelope::ResErr {
                                id,
                                error: err.to_error_object(),
                            },
                        );
                    }
                    let force = parsed.force.unwrap_or(false);
                    let busy_reason = service.active_jobs().busy_reason();
                    let res = if busy_reason.is_some() && !force {
                        UpdatePrepareResult {
                            ready: false,
                            busy_reason,
                            retry_after_ms: Some(2_000),
                        }
                    } else {
                        UpdatePrepareResult {
                            ready: true,
                            busy_reason: None,
                            retry_after_ms: None,
                        }
                    };
                    send_struct_ok(tx, id, &res)
                }
                Err(err) => try_send_or_disconnect(
                    tx,
                    Envelope::ResErr {
                        id,
                        error: ErrorObject::new(
                            ErrorCode::InvalidParams,
                            format!("invalid update.prepare params: {err}"),
                        ),
                    },
                ),
            }
        }
        "update.drain" => {
            match serde_json::from_value::<UpdateDrainParams>(Value::Object(params)) {
                Ok(parsed) => {
                    if let Err(err) = parsed.validate() {
                        return try_send_or_disconnect(
                            tx,
                            Envelope::ResErr {
                                id,
                                error: err.to_error_object(),
                            },
                        );
                    }
                    let force = parsed.force.unwrap_or(false);
                    state.draining.store(true, Ordering::SeqCst);
                    if tx
                        .try_send(build_readiness_envelope(service, true))
                        .is_err()
                    {
                        return Some(SessionExit::Disconnected);
                    }

                    let deadline_ms = parsed.effective_deadline_ms().unwrap_or(2_000);
                    let wait_cap =
                        Duration::from_millis(deadline_ms.saturating_sub(150).min(4_000));
                    let start = Instant::now();
                    while service.active_jobs().is_busy() && start.elapsed() < wait_cap {
                        thread::sleep(Duration::from_millis(10));
                    }

                    if service.active_jobs().is_busy() && !force {
                        state.draining.store(false, Ordering::SeqCst);
                        let _ = tx.try_send(build_readiness_envelope(service, false));
                        let res = UpdateDrainResult {
                            ready: false,
                            flushed: Some(false),
                            exiting: Some(false),
                            busy_reason: service.active_jobs().busy_reason(),
                        };
                        return send_struct_ok(tx, id, &res);
                    }

                    let res = UpdateDrainResult {
                        ready: true,
                        flushed: Some(true),
                        exiting: Some(true),
                        busy_reason: None,
                    };
                    let _ = send_struct_ok(tx, id, &res);
                    state.request_shutdown();
                    Some(SessionExit::Shutdown)
                }
                Err(err) => try_send_or_disconnect(
                    tx,
                    Envelope::ResErr {
                        id,
                        error: ErrorObject::new(
                            ErrorCode::InvalidParams,
                            format!("invalid update.drain params: {err}"),
                        ),
                    },
                ),
            }
        }
        other => try_send_or_disconnect(
            tx,
            Envelope::ResErr {
                id,
                error: ErrorObject::new(
                    ErrorCode::MethodNotFound,
                    format!("unsupported method '{other}' on product service '{SERVICE_NAME}'"),
                ),
            },
        ),
    }
}

fn handle_inbound_notify<B>(
    method: &str,
    params: Map<String, Value>,
    service: &MakerService<B>,
    state: &Arc<CtlDaemonState>,
    tx: &mpsc::SyncSender<Envelope>,
    broker: &mut SessionBrokerState,
) -> Option<SessionExit>
where
    B: CadToolBackend,
{
    match method {
        "theme.set" => {
            if let Ok(parsed) = serde_json::from_value::<ThemeSetParams>(Value::Object(params))
                && parsed.validate().is_ok()
            {
                let _ = state.apply_theme(&parsed);
            }
            None
        }
        "config.changed" | "config.maker.changed" => {
            if let Ok(parsed) = serde_json::from_value::<ConfigChangedParams>(Value::Object(params))
                && parsed.validate().is_ok()
            {
                handle_config_changed_notification(&parsed, service, state, tx, broker);
            }
            None
        }
        "hub.draining" => {
            let reconnect_ms = serde_json::from_value::<HubDrainingParams>(Value::Object(params))
                .ok()
                .map(|p| p.reconnect_after_ms.clamp(100, 250))
                .unwrap_or(150);
            Some(SessionExit::FastReconnect(Duration::from_millis(
                reconnect_ms,
            )))
        }
        "ctl.evicted" => Some(eviction_exit_action(&params)),
        "event.emit" => {
            let topic = params.get("topic").and_then(Value::as_str);
            if topic == Some("ctl.evicted") {
                let payload = params.get("payload").and_then(Value::as_object);
                return Some(match payload {
                    Some(map) => eviction_exit_action(map),
                    None => SessionExit::Disconnected,
                });
            }
            if topic == Some("config.maker.changed")
                && let Some(payload) = params.get("payload").cloned()
                && let Ok(parsed) = serde_json::from_value::<ConfigChangedParams>(payload)
                && parsed.validate().is_ok()
            {
                handle_config_changed_notification(&parsed, service, state, tx, broker);
            }
            None
        }
        _ => None,
    }
}

fn handle_config_changed_notification<B: CadToolBackend>(
    parsed: &ConfigChangedParams,
    service: &MakerService<B>,
    state: &Arc<CtlDaemonState>,
    tx: &mpsc::SyncSender<Envelope>,
    broker: &mut SessionBrokerState,
) {
    if parsed.file != "maker.toml" {
        let _ = state.check_and_record_hash(&parsed.file, &parsed.blake3);
        return;
    }
    if broker.has_inflight_blake3(&parsed.blake3) {
        return;
    }
    let suppressed = if service.has_brokered_config() {
        service.matches_clean_brokered_config_hash(&parsed.blake3)
    } else {
        !service.has_brokered_config_error()
            && state.has_recorded_hash("maker.toml", &parsed.blake3)
    };
    if suppressed {
        return;
    }
    broker.send_config_get(tx, false, Some(parsed.blake3.clone()));
    if !service.has_brokered_config() {
        let _ = state.reload_maker_config_if_changed(
            &service.config().maker_config_path,
            Some(&parsed.blake3),
        );
    }
}

fn eviction_exit_action(fields: &Map<String, Value>) -> SessionExit {
    if fields.get("reason").and_then(Value::as_str) == Some("hub_draining") {
        let ms = fields
            .get("reconnect_after_ms")
            .and_then(Value::as_u64)
            .map(|v| v.clamp(100, 250))
            .unwrap_or(150);
        SessionExit::FastReconnect(Duration::from_millis(ms))
    } else {
        SessionExit::Disconnected
    }
}

fn execute_command_invoke<B: CadToolBackend>(
    id: u64,
    params: Map<String, Value>,
    service: &MakerService<B>,
    approval_tokens: &ApprovalTokenStore,
    peer_audit_token: AuditToken,
    max_frame_bytes: usize,
) -> Envelope {
    let parsed: CommandInvokeParams = match serde_json::from_value(Value::Object(params)) {
        Ok(p) => p,
        Err(err) => {
            return Envelope::ResErr {
                id,
                error: ErrorObject::new(
                    ErrorCode::InvalidParams,
                    format!("invalid command.invoke params: {err}"),
                ),
            };
        }
    };
    if let Err(err) = parsed.validate() {
        return Envelope::ResErr {
            id,
            error: err.to_error_object(),
        };
    }

    let args_val = Value::Object(parsed.arguments.clone());
    if let Err(reason) = scan_json_for_secrets(&args_val) {
        return Envelope::ResErr {
            id,
            error: ErrorObject::new(ErrorCode::SecretRejected, reason),
        };
    }

    let Some(wire_tool) = command_to_wire_tool(&parsed.command) else {
        return Envelope::ResErr {
            id,
            error: ErrorObject::new(
                ErrorCode::MethodNotFound,
                format!(
                    "unknown command '{}' on service '{SERVICE_NAME}'",
                    parsed.command
                ),
            ),
        };
    };

    let approval_verified = if let Some(ref token) = parsed.approval_token {
        // Pre-check mcp-policy.toml before consuming a single-use approval_token so a token is
        // never burned against a policy-denied call.
        let policy = service.effective_policy();
        if policy.tier == PolicyTier::Off {
            let reason = policy
                .fail_closed_reason
                .as_deref()
                .unwrap_or("services.maker is disabled (mode = off)");
            return Envelope::ResErr {
                id,
                error: ErrorObject::new(
                    ErrorCode::PolicyDenied,
                    format!("maker service disabled fail-closed: {reason}"),
                ),
            };
        }
        if !policy.is_tool_permitted(wire_tool) {
            return Envelope::ResErr {
                id,
                error: ErrorObject::new(
                    ErrorCode::PolicyDenied,
                    format!(
                        "command '{}' is blocked by active mcp-policy.toml",
                        parsed.command
                    ),
                ),
            };
        }
        if tool_invocation_requires_write(wire_tool, &args_val)
            && policy.tier == PolicyTier::ReadOnly
        {
            return Envelope::ResErr {
                id,
                error: ErrorObject::new(
                    ErrorCode::PolicyDenied,
                    format!(
                        "command '{}' requires write access (mode = read-only)",
                        parsed.command
                    ),
                ),
            };
        }
        if let Err(reason) =
            approval_tokens.verify_and_consume(token, &parsed.command, &args_val, &peer_audit_token)
        {
            return Envelope::ResErr {
                id,
                error: ErrorObject::new(ErrorCode::Unauthorized, reason),
            };
        }
        true
    } else {
        false
    };

    let started = Instant::now();
    let tool_res = if approval_verified {
        service.invoke_tool_with_consumed_approval(wire_tool, &args_val)
    } else {
        service.invoke_tool(wire_tool, &args_val)
    };
    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

    let raw_text = tool_res
        .content
        .first()
        .map(|c| c.text.as_str())
        .unwrap_or("{}");
    let parsed_output: Value =
        serde_json::from_str(raw_text).unwrap_or_else(|_| json!({ "text": raw_text }));

    if let Err(reason) = scan_json_for_secrets(&parsed_output) {
        return Envelope::ResErr {
            id,
            error: ErrorObject::new(ErrorCode::SecretRejected, reason),
        };
    }

    if tool_res.is_error {
        let code_str = parsed_output
            .get("error_code")
            .and_then(Value::as_str)
            .unwrap_or("INTERNAL_ERROR");
        let msg = parsed_output
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("command invocation failed");
        let code = match code_str {
            "POLICY_OFF" | "POLICY_DENIED" | "READ_ONLY_MODE" => ErrorCode::PolicyDenied,
            "INVALID_PARAMS" => ErrorCode::InvalidParams,
            "UNKNOWN_TOOL" => ErrorCode::MethodNotFound,
            _ => ErrorCode::InternalError,
        };
        return Envelope::ResErr {
            id,
            error: ErrorObject::new(code, truncate_utf8(msg, 1024)),
        };
    }

    // If the tool staged a Pillar 5 Micro-Approval Card, return APPROVAL_REQUIRED with approval_id.
    if parsed_output.get("status").and_then(Value::as_str) == Some("pending_approval") {
        let msg = parsed_output
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("human Micro-Approval Card confirmation required");
        let mut err_obj = ErrorObject::new(ErrorCode::ApprovalRequired, truncate_utf8(msg, 1024));
        if let Some(raw_id) = parsed_output.get("approval_id").and_then(Value::as_str) {
            let formatted = if raw_id.starts_with("apr_") {
                raw_id.to_owned()
            } else {
                format!("apr_{raw_id}")
            };
            if is_valid_approval_id(&formatted) {
                err_obj = err_obj.with_approval_id(formatted);
            }
        }
        return Envelope::ResErr { id, error: err_obj };
    }

    let output_map = match parsed_output {
        Value::Object(map) => map,
        other => {
            let mut map = Map::new();
            map.insert("value".to_owned(), other);
            map
        }
    };

    let result_struct = CommandInvokeResult {
        command: parsed.command,
        service_id: SERVICE_NAME.to_owned(),
        duration_ms: Some(duration_ms),
        output: output_map,
    };
    let result_map = match struct_to_map(&result_struct) {
        Ok(map) => map,
        Err(err) => {
            return Envelope::ResErr {
                id,
                error: err.to_error_object(),
            };
        }
    };

    let env = Envelope::ResOk {
        id,
        result: result_map,
    };
    let cap = max_frame_bytes.min(MAX_FRAME_BYTES);
    match owo_ctl::encode_frame(&env, cap) {
        Ok(_) => env,
        Err(CtlError::FrameTooLarge { len, max }) => Envelope::ResErr {
            id,
            error: ErrorObject::new(
                ErrorCode::FrameTooLarge,
                format!("command output ({len} B) exceeds {max}-byte owo-ctl frame cap"),
            ),
        },
        Err(err) => Envelope::ResErr {
            id,
            error: err.to_error_object(),
        },
    }
}

fn build_health_report_envelope<B: CadToolBackend>(service: &MakerService<B>) -> Envelope {
    let policy = service.effective_policy();
    let status = if policy.tier == PolicyTier::Off {
        ServiceHealthStatus::Degraded
    } else {
        ServiceHealthStatus::Healthy
    };
    let busy_detail = service.active_jobs().busy_reason();
    let params = HealthReportParams {
        service_id: SERVICE_NAME.to_owned(),
        status,
        version: service.config().service_version.clone(),
        uptime_secs: service.uptime_secs(),
        heartbeat_age_ms: Some(0),
        ui_hang_count: Some(0),
        subsystems: vec![
            SubsystemHealth {
                name: "policy".to_owned(),
                status,
                detail: Some(policy.tier.as_str().to_owned()),
            },
            SubsystemHealth {
                name: "jobs".to_owned(),
                status: ServiceHealthStatus::Healthy,
                detail: busy_detail.or_else(|| Some("idle".to_owned())),
            },
        ],
        last_error: None,
    };
    let map = struct_to_map(&params).unwrap_or_default();
    Envelope::Notify {
        method: "health.report".to_owned(),
        seq: None,
        ts_ms: Some(now_unix_ms()),
        params: map,
    }
}

fn build_readiness_envelope<B: CadToolBackend>(
    service: &MakerService<B>,
    draining: bool,
) -> Envelope {
    let busy_reason = service.active_jobs().busy_reason();
    let readiness = if draining {
        ReadinessState::Draining
    } else if busy_reason.is_some() {
        ReadinessState::Busy
    } else {
        ReadinessState::Ready
    };
    let params = UpdateReadinessParams {
        service_id: SERVICE_NAME.to_owned(),
        readiness,
        busy_reason: if draining { None } else { busy_reason },
    };
    let map = struct_to_map(&params).unwrap_or_default();
    Envelope::Notify {
        method: "update.readiness".to_owned(),
        seq: None,
        ts_ms: Some(now_unix_ms()),
        params: map,
    }
}

fn build_run_state_event_envelope(ev: &MakerRunStateEvent) -> Option<Envelope> {
    let payload = ev.to_bounded_payload();
    let payload_val = Value::Object(payload.clone());
    if scan_json_for_secrets(&payload_val).is_err() {
        return None;
    }
    let encoded = serde_json::to_vec(&payload).ok()?;
    if encoded.len() > MAX_EVENT_PAYLOAD_BYTES {
        return None;
    }
    let mut params = Map::new();
    params.insert(
        "topic".to_owned(),
        Value::String("maker.run.state".to_owned()),
    );
    params.insert(
        "source_service".to_owned(),
        Value::String(SERVICE_NAME.to_owned()),
    );
    params.insert("payload".to_owned(), Value::Object(payload));
    Some(Envelope::Notify {
        method: "event.emit".to_owned(),
        seq: None,
        ts_ms: Some(now_unix_ms()),
        params,
    })
}

/// Runs the standalone local `kqueue` (`EVFILT_VNODE`) watcher on `maker.toml`'s parent
/// directory (Pillar 1), sharing `(file, blake3)` echo suppression with `config.changed`.
pub fn run_local_config_watcher(config_path: PathBuf, state: Arc<CtlDaemonState>) {
    set_current_thread_utility_qos();
    if let Some(bytes) = read_bounded_file_bytes(&config_path, MAX_LOCAL_CONFIG_BYTES) {
        let _ = state.check_and_record_hash("maker.toml", &blake3_hex(&bytes));
    }
    let Some(parent) = config_path.parent() else {
        return;
    };
    let mut watcher = DirWatcher::new(parent).ok();
    while !state.is_shutdown_requested() {
        if watcher.is_none() {
            watcher = DirWatcher::new(parent).ok();
        }
        let changed = match watcher.as_mut() {
            Some(w) => w.wait_change(Duration::from_millis(1_000)).unwrap_or(false),
            None => {
                thread::sleep(Duration::from_millis(1_000));
                false
            }
        };
        if changed {
            let _ = state.reload_maker_config_if_changed(&config_path, None);
        }
    }
}

fn read_bounded_file_bytes(path: &Path, max_bytes: usize) -> Option<Vec<u8>> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .ok()?;
    let mut buf = Vec::new();
    file.take((max_bytes + 1) as u64)
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() > max_bytes {
        return None;
    }
    Some(buf)
}

fn send_struct_ok<T: serde::Serialize>(
    tx: &mpsc::SyncSender<Envelope>,
    id: u64,
    value: &T,
) -> Option<SessionExit> {
    match struct_to_map(value) {
        Ok(result) => try_send_or_disconnect(tx, Envelope::ResOk { id, result }),
        Err(err) => try_send_or_disconnect(
            tx,
            Envelope::ResErr {
                id,
                error: err.to_error_object(),
            },
        ),
    }
}

fn struct_to_map<T: serde::Serialize>(value: &T) -> Result<Map<String, Value>, CtlError> {
    match serde_json::to_value(value)
        .map_err(|err| CtlError::InvalidFrame(format!("serialize owo-ctl payload: {err}")))?
    {
        Value::Object(map) => Ok(map),
        _ => Err(CtlError::InvalidFrame(
            "expected JSON object for owo-ctl payload".into(),
        )),
    }
}

fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_unsupported_version_diagnostic_handles_local_remote_fallback_and_truncation() {
        let local =
            CtlError::UnsupportedVersion(UnsupportedVersionData::new("3.0.0", "3.0.0", "2.0.0"));
        let local_msg = extract_unsupported_version_diagnostic(&local);
        assert!(local_msg.as_deref().is_some_and(|s| {
            s.contains("2.0.0") && s.contains("3.0.0") && s.contains("owo update")
        }));

        let fallback = CtlError::Remote(ErrorObject::new(
            ErrorCode::UnsupportedVersion,
            "legacy major mismatch",
        ));
        let fallback_msg = extract_unsupported_version_diagnostic(&fallback);
        assert!(
            fallback_msg
                .as_deref()
                .is_some_and(|s| s.contains("legacy major mismatch"))
        );

        assert!(extract_unsupported_version_diagnostic(&CtlError::HandshakeRequired).is_none());

        let state = CtlDaemonState::new();
        state.record_version_mismatch_diagnostic("x".repeat(2_048));
        assert_eq!(
            state.version_mismatch_diagnostic().map(|s| s.len()),
            Some(512)
        );
    }
}

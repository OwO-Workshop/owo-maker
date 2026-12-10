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
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use owo_cad_mcp::CadToolBackend;
use owo_ctl::{
    BackoffConfig, ClientIdentity, CtlClient, CtlError, DirWatcher, Envelope, ErrorCode,
    HelloParams, LogContext, LogLevel, MAX_FRAME_BYTES, MIN_PROTOCOL_VERSION, OwoLogger,
    PROTOCOL_NAME, PROTOCOL_VERSION, PeerAuthPolicy, PeerRole, ReconnectMachine, ThemePreset,
    ThemeSetParams, UnsupportedVersionData,
};
use owo_maker_config::load_from_path;
use serde_json::{Map, Value};

use crate::logging::{
    MakerLoggingSettings, emit_maker_log, parse_logging_settings_from_toml, resolve_owo_config_path,
};
use crate::peer::default_peer_auth_policy;
use crate::security::{ApprovalTokenStore, blake3_hex};
use crate::service::{MakerService, SERVICE_NAME};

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

mod envelopes;
mod manifest;
mod session;

pub use manifest::build_maker_ability_manifest;
use session::{SessionExit, run_connected_session, try_send_or_disconnect};

/// Configuration for the background `owo-ctl/v1` daemon client.
#[derive(Clone)]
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
    /// Optional explicit [`OwoLogger`] (defaults to `None`, using [`OwoLogger::global()`]).
    pub logger: Option<Arc<OwoLogger>>,
}

impl std::fmt::Debug for CtlDaemonConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CtlDaemonConfig")
            .field("owod_socket_path", &self.owod_socket_path)
            .field("direct_socket_path", &self.direct_socket_path)
            .field("health_interval", &self.health_interval)
            .field("backoff", &self.backoff)
            .field("peer_auth_policy", &self.peer_auth_policy)
            .field("state_debounce", &self.state_debounce)
            .field("unified_approvals_dir", &self.unified_approvals_dir)
            .field("has_logger", &self.logger.is_some())
            .finish()
    }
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
            logger: None,
        }
    }
}

/// Shared runtime state observed by the CLI serve loop, local config watcher, and tests.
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
    logging_reload_count: AtomicUsize,
    current_log_level: Mutex<LogLevel>,
    logger: Mutex<Option<Arc<OwoLogger>>>,
    negotiated_session: Mutex<Option<(String, Vec<String>)>>,
    version_mismatch_diagnostic: Mutex<Option<String>>,
}

impl std::fmt::Debug for CtlDaemonState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CtlDaemonState")
            .field("shutdown", &self.shutdown)
            .field("security_halted", &self.security_halted)
            .field("draining", &self.draining)
            .field("sleeping", &self.sleeping)
            .field("config_reload_count", &self.config_reload_count)
            .field("theme_update_count", &self.theme_update_count)
            .field("logging_reload_count", &self.logging_reload_count)
            .finish()
    }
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
            logging_reload_count: AtomicUsize::new(0),
            current_log_level: Mutex::new(LogLevel::Info),
            logger: Mutex::new(None),
            negotiated_session: Mutex::new(None),
            version_mismatch_diagnostic: Mutex::new(None),
        }
    }

    /// Attaches an explicit [`OwoLogger`] (useful for isolated tests without touching the
    /// process-wide global logger singleton).
    #[must_use]
    pub fn with_logger(self, logger: Arc<OwoLogger>) -> Self {
        self.set_logger(Some(logger));
        self
    }

    /// Replaces or clears the explicit [`OwoLogger`] attached to this daemon state.
    pub fn set_logger(&self, logger: Option<Arc<OwoLogger>>) {
        let mut slot = self
            .logger
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *slot = logger;
    }

    /// Returns the number of live `[logging]` reloads applied.
    #[must_use]
    pub fn logging_reload_count(&self) -> usize {
        self.logging_reload_count.load(Ordering::SeqCst)
    }

    /// Returns the most recently applied configured [`LogLevel`].
    #[must_use]
    pub fn current_log_level(&self) -> LogLevel {
        *self
            .current_log_level
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Emits a structured JSONL log record via the attached [`OwoLogger`] or global singleton.
    pub(crate) fn emit_log(
        &self,
        level: LogLevel,
        target: &str,
        event: &str,
        fields: Map<String, Value>,
    ) {
        let attached = self
            .logger
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        emit_maker_log(
            attached.as_deref(),
            level,
            target,
            event,
            LogContext::default(),
            fields,
        );
    }

    /// Applies `[logging]` settings live to the active [`OwoLogger`] (attached and/or global)
    /// with zero restart, honoring `OWO_LOG` > `logging.services.maker` > `logging.level` > `info`.
    pub fn apply_logging_settings(
        &self,
        settings: &MakerLoggingSettings,
        source: &str,
    ) -> LogLevel {
        let next_level = settings.effective_configured_level();
        let attached = self
            .logger
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        let mut effective = next_level;
        if let Some(ref logger) = attached {
            logger.set_level(next_level);
            effective = logger.effective_level();
        }
        if let Some(global) = OwoLogger::global() {
            global.set_level(next_level);
            if attached.is_none() {
                effective = global.effective_level();
            }
        }
        {
            let mut slot = self
                .current_log_level
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *slot = next_level;
        }
        self.logging_reload_count.fetch_add(1, Ordering::SeqCst);

        let mut fields = Map::new();
        fields.insert("source".into(), Value::String(source.to_owned()));
        fields.insert(
            "configured_level".into(),
            Value::String(next_level.as_str().to_owned()),
        );
        fields.insert(
            "effective_level".into(),
            Value::String(effective.as_str().to_owned()),
        );
        self.emit_log(
            LogLevel::Debug,
            "maker::ctl_daemon",
            "logging.reloaded",
            fields,
        );
        effective
    }

    /// Attempts to reload `[logging]` from `owo.toml` if its BLAKE3 digest differs from the
    /// last applied digest. Fails closed on invalid TOML/levels (preserving the LKG level).
    pub fn reload_owo_logging_if_changed(
        &self,
        owo_config_path: &Path,
        explicit_blake3: Option<&str>,
    ) -> bool {
        let Some(bytes) = read_bounded_file_bytes(owo_config_path, MAX_LOCAL_CONFIG_BYTES) else {
            return false;
        };
        let digest = explicit_blake3
            .map(str::to_owned)
            .unwrap_or_else(|| blake3_hex(&bytes));
        {
            let map = self
                .last_hashes
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if map.get("owo.toml").is_some_and(|prev| prev == &digest) {
                return false;
            }
        }
        let Ok(raw) = std::str::from_utf8(&bytes) else {
            return false;
        };
        let Ok(settings) = parse_logging_settings_from_toml(raw) else {
            return false;
        };
        if !self.check_and_record_hash("owo.toml", &digest) {
            return false;
        }
        let _ = self.apply_logging_settings(&settings, "local_kqueue");
        true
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
            drop(slot);
            let mut fields = Map::new();
            fields.insert("reason".into(), Value::String(diagnostic.clone()));
            self.emit_log(
                LogLevel::Error,
                "maker::ctl_daemon",
                "ctl.security_halted",
                fields,
            );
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
    if let Some(ref logger) = config.logger {
        state.set_logger(Some(Arc::clone(logger)));
    }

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

/// Runs the standalone local `kqueue` (`EVFILT_VNODE`) watcher on `maker.toml`'s parent
/// directory (Pillar 1), sharing `(file, blake3)` echo suppression with `config.changed` and
/// reloading `[logging]` from sibling `owo.toml` when `owod` is not running.
pub fn run_local_config_watcher(config_path: PathBuf, state: Arc<CtlDaemonState>) {
    set_current_thread_utility_qos();
    if let Some(bytes) = read_bounded_file_bytes(&config_path, MAX_LOCAL_CONFIG_BYTES) {
        let _ = state.check_and_record_hash("maker.toml", &blake3_hex(&bytes));
    }
    let owo_config_path = resolve_owo_config_path(&config_path);
    if let Some(ref owo_path) = owo_config_path
        && let Some(bytes) = read_bounded_file_bytes(owo_path, MAX_LOCAL_CONFIG_BYTES)
    {
        let _ = state.check_and_record_hash("owo.toml", &blake3_hex(&bytes));
        if let Ok(raw) = std::str::from_utf8(&bytes)
            && let Ok(settings) = parse_logging_settings_from_toml(raw)
        {
            let _ = state.apply_logging_settings(&settings, "local_startup");
        }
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
            if let Some(ref owo_path) = owo_config_path {
                let _ = state.reload_owo_logging_if_changed(owo_path, None);
            }
        } else if let Some(ref owo_path) = owo_config_path {
            // In-place overwrites (O_TRUNC) do not emit parent-directory EVFILT_VNODE events on
            // macOS; checking on the 1 s idle wake catches non-atomic edits while atomic renames
            // from `owo config set` still fire immediately via kqueue.
            let _ = state.reload_owo_logging_if_changed(owo_path, None);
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

        let fallback = CtlError::Remote(owo_ctl::ErrorObject::new(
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

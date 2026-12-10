//! Active `owod.sock` session loop, inbound frame dispatch, and outbound telemetry.

use std::collections::HashMap;
use std::io::{ErrorKind, Read, Write};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use owo_cad_mcp::CadToolBackend;
use owo_ctl::{
    AuditToken, CommandInvokeParams, CommandInvokeResult, ConfigChangedParams, ConfigGetParams,
    ConfigGetResult, CtlClient, CtlError, Envelope, ErrorCode, ErrorObject, EventSubscribeParams,
    FrameDecoder, HubDrainingParams, LogLevel, MAX_FRAME_BYTES, MAX_INFLIGHT_REQUESTS,
    MAX_SUN_PATH_BYTES, PollInterest, ReconnectMachine, RegisterParams, SplitStream,
    StateDeltaParams, StateWatchParams, StateWatchResult, ThemeSetParams, ThemeSetResult,
    UpdateDrainParams, UpdateDrainResult, UpdatePrepareParams, UpdatePrepareResult, encode_frame,
    is_valid_approval_id, is_valid_surface_id, wait_ready,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::approvals::OwodApprovalBackend;
use crate::logging::{parse_logging_settings_from_json, resolve_owo_config_path};
use crate::policy::PolicyTier;
use crate::security::{ApprovalTokenStore, scan_json_for_secrets};
use crate::service::{
    MakerRunStateEvent, MakerService, SERVICE_NAME, command_to_wire_tool,
    tool_invocation_requires_write,
};

use super::envelopes::{
    build_health_report_envelope, build_readiness_envelope, build_run_state_event_envelope,
    build_state_publish_envelope,
};
use super::{
    CtlDaemonConfig, CtlDaemonState, NegotiationResetGuard, OUTBOUND_QUEUE_CAP, build_hello_params,
    build_maker_ability_manifest, maker_capabilities, send_struct_ok,
    set_current_thread_utility_qos, struct_to_map, truncate_utf8,
};

type OutboundTx = mpsc::SyncSender<Option<Envelope>>;

pub(super) enum SessionExit {
    Shutdown,
    /// Graceful `lifecycle.quit`: flush ACK via `writer_handle.join()` before flipping `state.shutdown`.
    LifecycleQuit,
    FastReconnect(Duration),
    Disconnected,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct LifecycleCloseWindowsParams {
    #[serde(default)]
    surface: Option<String>,
    #[serde(default)]
    all: Option<bool>,
}

impl LifecycleCloseWindowsParams {
    fn validate(&self) -> Result<(), CtlError> {
        match (self.surface.as_deref(), self.all) {
            (Some(surface), None | Some(false)) => {
                if !is_valid_surface_id(surface) {
                    let preview = truncate_utf8(surface, 64);
                    return Err(CtlError::InvalidParams(format!(
                        "lifecycle.close_windows: invalid surface id '{preview}'"
                    )));
                }
                Ok(())
            }
            (None, Some(true)) => Ok(()),
            (Some(_), Some(true)) => Err(CtlError::InvalidParams(
                "lifecycle.close_windows: cannot specify both 'surface' and 'all: true'".into(),
            )),
            (None, None | Some(false)) => Err(CtlError::InvalidParams(
                "lifecycle.close_windows: must specify either 'surface' or 'all: true'".into(),
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct LifecycleCloseWindowsResult {
    closed_count: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct LifecycleQuitParams {
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    deadline_ms: Option<u64>,
}

impl LifecycleQuitParams {
    fn validate(&self) -> Result<(), CtlError> {
        if let Some(ref reason) = self.reason {
            let len = reason.chars().count();
            if len == 0 || len > 128 {
                return Err(CtlError::InvalidParams(format!(
                    "lifecycle.quit reason length {len} outside 1..=128"
                )));
            }
        }
        if let Some(deadline) = self.deadline_ms
            && !(500..=60_000).contains(&deadline)
        {
            return Err(CtlError::InvalidParams(format!(
                "lifecycle.quit deadline_ms {deadline} outside 500..=60000"
            )));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct LifecycleQuitResult {
    accepted: bool,
    exiting: bool,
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
    pending_logging_watch_id: Option<u64>,
}

impl SessionBrokerState {
    fn new() -> Self {
        Self {
            next_req_id: 1_000,
            pending_config_gets: HashMap::new(),
            pending_logging_watch_id: None,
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

    fn send_subscribe(&mut self, tx: &OutboundTx) {
        let params = EventSubscribeParams {
            topics: vec![
                "config.maker.changed".to_owned(),
                "logging.changed".to_owned(),
            ],
        };
        if let Ok(map) = struct_to_map(&params) {
            let id = self.alloc_req_id();
            try_send_logged(
                tx,
                Envelope::Req {
                    id,
                    method: "event.subscribe".to_owned(),
                    params: map,
                },
                "event.subscribe",
            );
        }
    }

    fn send_logging_state_watch(&mut self, tx: &OutboundTx) {
        let params = StateWatchParams {
            service_id: Some("control".to_owned()),
            key: Some("logging".to_owned()),
        };
        if let Ok(map) = struct_to_map(&params) {
            let id = self.alloc_req_id();
            if try_send_logged(
                tx,
                Envelope::Req {
                    id,
                    method: "state.watch".to_owned(),
                    params: map,
                },
                "state.watch(control.logging)",
            ) {
                self.pending_logging_watch_id = Some(id);
            }
        }
    }

    fn send_config_get(
        &mut self,
        tx: &OutboundTx,
        is_initial: bool,
        expected_blake3: Option<String>,
    ) {
        let params = ConfigGetParams {
            file: "maker.toml".to_owned(),
        };
        if let Ok(map) = struct_to_map(&params) {
            let id = self.alloc_req_id();
            if tx
                .try_send(Some(Envelope::Req {
                    id,
                    method: "config.get".to_owned(),
                    params: map,
                }))
                .is_ok()
            {
                self.pending_config_gets
                    .insert(id, (is_initial, expected_blake3));
            }
        }
    }
}

pub(super) fn run_connected_session<B>(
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

    let (tx, rx) = mpsc::sync_channel::<Option<Envelope>>(OUTBOUND_QUEUE_CAP);
    let writer_dead = Arc::new(AtomicBool::new(false));
    let writer_dead_flag = Arc::clone(&writer_dead);
    let mut writer_stream = split.writer;
    let write_timeout = Duration::from_millis(owo_ctl::WRITE_TIMEOUT_MS);

    let exit_reason = thread::scope(|scope| {
        let writer_handle = scope.spawn(move || {
            set_current_thread_utility_qos();
            while let Ok(Some(env)) = rx.recv() {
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
                try_send_logged(&event_tx, env, "maker.run.state");
            }
        })));

        let mut broker = SessionBrokerState::new();
        broker.send_subscribe(&tx);
        broker.send_config_get(&tx, true, None);
        broker.send_logging_state_watch(&tx);

        let mut conn_fields = Map::new();
        conn_fields.insert(
            "protocol_version".into(),
            Value::String(hello_res.negotiated_protocol_version.to_string()),
        );
        state.emit_log(
            LogLevel::Info,
            "maker::ctl_daemon",
            "ctl.connected",
            conn_fields,
        );

        // Emit initial health.report, update.readiness, and state.publish immediately after registration.
        let mut last_health_sent = Instant::now();
        let mut last_busy = service.active_jobs().is_busy();
        let mut last_draining = state.draining.load(Ordering::SeqCst);
        let mut last_published_rev = service.state_revision();
        let mut last_published_sleeping = state.is_sleeping();
        let mut last_state_published_at = Instant::now();
        try_send_logged(
            &tx,
            build_health_report_envelope(service),
            "initial health.report",
        );
        try_send_logged(
            &tx,
            build_readiness_envelope(service, last_draining),
            "initial update.readiness",
        );
        if let Some(env) = build_state_publish_envelope(service, last_published_sleeping) {
            try_send_logged(&tx, env, "initial state.publish");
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
                try_send_logged(
                    &tx,
                    build_readiness_envelope(service, now_draining),
                    "update.readiness",
                );
                try_send_logged(&tx, build_health_report_envelope(service), "health.report");
                last_health_sent = Instant::now();
            } else if last_health_sent.elapsed() >= config.health_interval {
                try_send_logged(
                    &tx,
                    build_health_report_envelope(service),
                    "periodic health.report",
                );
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
                    Some(env) => tx.try_send(Some(env)).is_ok(),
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
            try_send_logged(&tx, env, "sleeping state.publish");
        }

        let lifecycle_quit_requested = matches!(exit_reason, SessionExit::LifecycleQuit);
        if state.is_shutdown_requested() {
            exit_reason = SessionExit::Shutdown;
        }

        service.set_run_event_sink(None);
        service.set_unified_approval_backend(None);
        service.clear_brokered_config();
        if lifecycle_quit_requested {
            // FIFO flush-and-stop sentinel so `writer_handle` exits immediately after writing the
            // ACK without waiting for any in-flight `command.invoke` workers holding `tx` clones.
            if tx.send(None).is_err() {
                let _ = writeln!(
                    std::io::stderr(),
                    "owo-maker ctl_daemon: outbound writer disconnected before lifecycle.quit flush sentinel"
                );
            }
        }
        drop(tx);
        let _ = writer_handle.join();
        if lifecycle_quit_requested {
            // Normative ACK-before-exit ([LIFE-01]): only flip shutdown after the writer thread
            // has flushed `{ accepted: true, exiting: true }` onto the socket.
            let ack_flushed = !writer_dead.load(Ordering::SeqCst);
            let mut fields = Map::new();
            fields.insert("ack_flushed".into(), Value::Bool(ack_flushed));
            state.emit_log(
                if ack_flushed {
                    LogLevel::Info
                } else {
                    LogLevel::Warn
                },
                "maker::ctl_daemon",
                "lifecycle.quit",
                fields,
            );
            state.request_shutdown();
        }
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
    tx: &OutboundTx,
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
    if broker.pending_logging_watch_id == Some(id) {
        broker.pending_logging_watch_id = None;
        if let Ok(parsed) = serde_json::from_value::<StateWatchResult>(Value::Object(result))
            && parsed.validate().is_ok()
        {
            for entry in &parsed.snapshot {
                if entry.service_id == "control"
                    && entry.key == "logging"
                    && let Some(settings) = parse_logging_settings_from_json(&entry.payload)
                {
                    let _ =
                        state.apply_owo_logging_with_hash(&settings, None, "owod_state_snapshot");
                }
            }
        }
        return;
    }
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
    if broker.pending_logging_watch_id == Some(id) {
        broker.pending_logging_watch_id = None;
        return;
    }
    if broker.pending_config_gets.remove(&id).is_some() && error.code != ErrorCode::MethodNotFound {
        service.record_brokered_config_error(format!(
            "owod config.get failed ({:?}): {}",
            error.code, error.message
        ));
    }
}

fn try_send_logged(tx: &OutboundTx, env: Envelope, context: &'static str) -> bool {
    match tx.try_send(Some(env)) {
        Ok(()) => true,
        Err(mpsc::TrySendError::Full(_)) => {
            let _ = writeln!(
                std::io::stderr(),
                "owo-maker ctl_daemon: outbound queue full while sending {context}; frame dropped"
            );
            false
        }
        Err(mpsc::TrySendError::Disconnected(_)) => {
            let _ = writeln!(
                std::io::stderr(),
                "owo-maker ctl_daemon: outbound writer disconnected while sending {context}"
            );
            false
        }
    }
}

pub(super) fn try_send_or_disconnect(tx: &OutboundTx, env: Envelope) -> Option<SessionExit> {
    if tx.try_send(Some(env)).is_err() {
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
    tx: &OutboundTx,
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
                let _ = tx_worker.send(Some(response));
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
                        .try_send(Some(build_readiness_envelope(service, true)))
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
                        try_send_logged(
                            tx,
                            build_readiness_envelope(service, false),
                            "restore update.readiness",
                        );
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
        "lifecycle.close_windows" => {
            match serde_json::from_value::<LifecycleCloseWindowsParams>(Value::Object(params)) {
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
                    state.touch_activity();
                    let res = LifecycleCloseWindowsResult { closed_count: 0 };
                    send_struct_ok(tx, id, &res)
                }
                Err(err) => try_send_or_disconnect(
                    tx,
                    Envelope::ResErr {
                        id,
                        error: ErrorObject::new(
                            ErrorCode::InvalidParams,
                            format!("invalid lifecycle.close_windows params: {err}"),
                        ),
                    },
                ),
            }
        }
        "lifecycle.quit" => {
            match serde_json::from_value::<LifecycleQuitParams>(Value::Object(params)) {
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
                    let res = LifecycleQuitResult {
                        accepted: true,
                        exiting: true,
                    };
                    match struct_to_map(&res) {
                        Ok(result) => {
                            // Reliable blocking send (bounded by writer_handle's write_timeout) so
                            // the ACK is never dropped under outbound burst load.
                            if tx.send(Some(Envelope::ResOk { id, result })).is_err() {
                                let _ = writeln!(
                                    std::io::stderr(),
                                    "owo-maker ctl_daemon: outbound writer disconnected before queueing lifecycle.quit ACK"
                                );
                            }
                        }
                        Err(err) => {
                            let _ = writeln!(
                                std::io::stderr(),
                                "owo-maker ctl_daemon: failed serializing lifecycle.quit ACK: {err}"
                            );
                        }
                    }
                    Some(SessionExit::LifecycleQuit)
                }
                Err(err) => try_send_or_disconnect(
                    tx,
                    Envelope::ResErr {
                        id,
                        error: ErrorObject::new(
                            ErrorCode::InvalidParams,
                            format!("invalid lifecycle.quit params: {err}"),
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
    tx: &OutboundTx,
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
        "state.delta" => {
            if let Ok(parsed) = serde_json::from_value::<StateDeltaParams>(Value::Object(params))
                && parsed.validate().is_ok()
                && parsed.service_id == "control"
                && parsed.key == "logging"
                && !parsed.removed
                && let Some(ref payload) = parsed.payload
                && let Some(settings) = parse_logging_settings_from_json(payload)
            {
                let _ = state.apply_owo_logging_with_hash(&settings, None, "owod_state_delta");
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
            if topic == Some("logging.changed")
                && let Some(payload) = params.get("payload").and_then(Value::as_object)
                && let Some(settings) = parse_logging_settings_from_json(payload)
            {
                let digest = payload.get("blake3").and_then(Value::as_str);
                let _ =
                    state.apply_owo_logging_with_hash(&settings, digest, "owod_logging_changed");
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
    tx: &OutboundTx,
    broker: &mut SessionBrokerState,
) {
    if parsed.file != "maker.toml" {
        let touches_logging = parsed.changed_keys.is_empty()
            || parsed
                .changed_keys
                .iter()
                .any(|k| k == "logging" || k.starts_with("logging."));
        if parsed.file == "owo.toml"
            && touches_logging
            && let Some(owo_path) = resolve_owo_config_path(&service.config().maker_config_path)
        {
            let _ = state.reload_owo_logging_if_changed(
                &owo_path,
                Some(&parsed.blake3),
                "owod_config_changed",
            );
            return;
        }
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

//! Integration tests for Ticket #23: `owo-ctl/v1` daemon client, 25-command `AbilityManifest`,
//! Pillar 5 `approval_token` binding, `RULE-036` secret rejection, `launchd` socket adoption,
//! non-blocking `command.invoke` + `ping`/`update.prepare`/`update.drain`, echo suppression,
//! `SecurityHalted` fail-closed behavior, and `hub.draining` fast reconnect.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use owo_cad_fs::{StagedTempDir, resolve_staging_root};
use owo_cad_mcp::{CadToolBackend, ServerConfig, ToolDomainError};
use owo_ctl::{
    BackoffConfig, CtlClient, CtlError, CtlServerSession, CtlUnixListener, Envelope, ErrorCode,
    ErrorObject, HelloSnapshot, MIN_PROTOCOL_VERSION, PROTOCOL_NAME, PROTOCOL_VERSION,
    PROTOCOL_VERSION_STR, PeerAuthPolicy, PeerRole, ProtocolCompat, ProtocolVersion,
    ServerConfig as CtlServerConfig, ThemePreset, VerifiedPeer, is_valid_approval_id, read_frame,
    write_frame,
};
use owo_maker_ipc::{
    ApprovalTokenStore, ControlSocketListener, CtlDaemonConfig, CtlDaemonState, FreecadStatus,
    MAKER_COMMAND_MAPPINGS, MakerRunStateEvent, MakerService, MakerServiceConfig, RpcClient,
    SERVICE_RPC_SEMVER, SERVICE_RPC_VERSION, ServiceDescribeResult, ServiceHandler,
    build_hello_params, build_maker_ability_manifest, command_to_wire_tool, maker_capabilities,
    serve_rpc_connection_with_shutdown, spawn_ctl_daemon, wire_to_command_name,
};
use serde_json::{Map, Value, json};

type TestResult = Result<(), String>;

struct MockBackend {
    block_mcad_build: Option<Arc<Barrier>>,
    large_status_bytes: Option<usize>,
    calls: Mutex<Vec<String>>,
}

impl MockBackend {
    fn new() -> Self {
        Self {
            block_mcad_build: None,
            large_status_bytes: None,
            calls: Mutex::new(Vec::new()),
        }
    }

    fn with_build_barrier(barrier: Arc<Barrier>) -> Self {
        Self {
            block_mcad_build: Some(barrier),
            large_status_bytes: None,
            calls: Mutex::new(Vec::new()),
        }
    }

    fn with_large_status(bytes: usize) -> Self {
        Self {
            block_mcad_build: None,
            large_status_bytes: Some(bytes),
            calls: Mutex::new(Vec::new()),
        }
    }
}

impl CadToolBackend for MockBackend {
    fn call_tool(
        &self,
        tool_name: &str,
        arguments: &Value,
        _config: &ServerConfig,
    ) -> Result<Value, ToolDomainError> {
        if let Ok(mut calls) = self.calls.lock() {
            calls.push(tool_name.to_owned());
        }
        if tool_name == "cad_status"
            && let Some(len) = self.large_status_bytes
        {
            return Ok(json!({
                "ok": true,
                "tool": tool_name,
                "blob": "x".repeat(len),
            }));
        }
        if tool_name == "mcad_build"
            && let Some(ref barrier) = self.block_mcad_build
        {
            // Release test thread once build is active, then wait for test thread to let us finish.
            barrier.wait();
            barrier.wait();
        }
        Ok(json!({
            "ok": true,
            "tool": tool_name,
            "args": arguments,
            "toolchains": {
                "kicad_cli": { "available": true, "version": "10.0.8" }
            }
        }))
    }
}

fn write_private_file(path: &Path, content: &str) -> TestResult {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("chmod dir: {e}"))?;
    }
    fs::write(path, content).map_err(|e| format!("write {}: {e}", path.display()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("chmod file: {e}"))?;
    Ok(())
}

fn build_test_service<B: CadToolBackend>(
    root: &Path,
    policy_mode: &str,
    backend: B,
) -> Result<Arc<MakerService<B>>, String> {
    let ws = root.join("ws");
    fs::create_dir_all(&ws).map_err(|e| format!("mkdir ws: {e}"))?;
    let cfg_dir = root.join("cfg");
    let policy_path = cfg_dir.join("mcp-policy.toml");
    write_private_file(
        &policy_path,
        &format!(
            "schema_version = 1\ndefault_action = \"off\"\n\n[services.maker]\nmode = \"{policy_mode}\"\nallow_cloud_upload = false\nallow_unapproved_writes = false\n"
        ),
    )?;
    let maker_cfg = cfg_dir.join("maker.toml");
    write_private_file(
        &maker_cfg,
        "schema_version = 1\nlocal_only = true\n\n[dfm]\nenabled = true\nallow_cloud_upload = false\n",
    )?;
    let approvals_dir = root.join("approvals");
    let svc_cfg = MakerServiceConfig::new(ws, policy_path, maker_cfg, approvals_dir);
    let svc = MakerService::new(backend, svc_cfg).with_freecad_probe(|| FreecadStatus {
        available: true,
        optional: true,
        path: Some("/Applications/FreeCAD.app/Contents/Resources/bin/freecadcmd".to_owned()),
        version: Some("FreeCAD 1.0.0".to_owned()),
        error: None,
    });
    Ok(Arc::new(svc))
}

fn accept_hello_and_register(
    listener: &CtlUnixListener,
) -> Result<
    (
        CtlServerSession<std::os::unix::net::UnixStream>,
        Map<String, Value>,
    ),
    String,
> {
    let (stream, peer) = listener
        .accept_verified()
        .map_err(|e| format!("accept_verified: {e}"))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| format!("set_read_timeout: {e}"))?;
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| format!("set_write_timeout: {e}"))?;
    let mut session = CtlServerSession::new(stream, peer);
    let _hello = session
        .accept_hello(
            &CtlServerConfig::default(),
            "ses_0123456789abcdef0123456789abcdef".to_owned(),
            HelloSnapshot {
                theme_preset: ThemePreset::OwoBrass,
                config_rev: 1,
            },
        )
        .map_err(|e| format!("accept_hello: {e}"))?;

    let reg_env = session
        .recv_envelope()
        .map_err(|e| format!("recv register: {e}"))?;
    let (reg_id, reg_params) = match reg_env {
        Envelope::Req { id, method, params } if method == "register" => (id, params),
        other => return Err(format!("expected register req, got {other:?}")),
    };
    let mut reg_res = Map::new();
    reg_res.insert("registered".to_owned(), Value::Bool(true));
    reg_res.insert("service_id".to_owned(), Value::String("maker".to_owned()));
    reg_res.insert("registry_rev".to_owned(), Value::from(1u64));
    session
        .send_response_ok(reg_id, reg_res)
        .map_err(|e| format!("send register ok: {e}"))?;
    Ok((session, reg_params))
}

fn new_staged_dir(prefix: &str) -> Result<StagedTempDir, String> {
    let staging_root = resolve_staging_root(Path::new(env!("CARGO_MANIFEST_DIR")))
        .map_err(|e| format!("resolve_staging_root: {e}"))?;
    StagedTempDir::create(&staging_root, prefix).map_err(|e| format!("StagedTempDir: {e}"))
}

fn read_until_res(
    stream: &mut std::os::unix::net::UnixStream,
    expected_id: u64,
) -> Result<Envelope, String> {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        let env =
            read_frame(stream, owo_ctl::MAX_FRAME_BYTES).map_err(|e| format!("read_frame: {e}"))?;
        match &env {
            Envelope::ResOk { id, .. } | Envelope::ResErr { id, .. } if *id == expected_id => {
                return Ok(env);
            }
            _ => continue,
        }
    }
    Err(format!("timed out waiting for response id={expected_id}"))
}

#[test]
fn ability_manifest_exposes_all_25_commands_events_and_surfaces_and_validates() -> TestResult {
    let manifest = build_maker_ability_manifest();
    manifest
        .validate()
        .map_err(|e| format!("manifest validation failed: {e}"))?;

    assert_eq!(manifest.commands.len(), 25);
    for &(cmd, wire) in &MAKER_COMMAND_MAPPINGS {
        assert_eq!(command_to_wire_tool(cmd), Some(wire));
        assert_eq!(wire_to_command_name(wire), Some(cmd));
        let spec = manifest
            .commands
            .iter()
            .find(|c| c.name == cmd)
            .ok_or_else(|| format!("missing command {cmd} in AbilityManifest"))?;
        assert!(spec.input_schema.contains_key("$schema"));
        assert!(spec.output_schema.contains_key("$schema"));
    }
    assert_eq!(
        wire_to_command_name("owo_maker_cad_status"),
        Some("maker.status")
    );

    assert_eq!(manifest.events.len(), 1);
    assert_eq!(manifest.events[0].topic, "maker.run.state");
    assert!(manifest.events[0].payload_schema.is_some());

    assert_eq!(manifest.surfaces.len(), 5);
    let paths: Vec<Option<&str>> = manifest
        .surfaces
        .iter()
        .map(|s| s.path.as_deref())
        .collect();
    assert_eq!(
        paths,
        vec![
            None,
            Some("health"),
            Some("runs"),
            Some("config"),
            Some("approvals")
        ]
    );
    Ok(())
}

#[test]
fn maker_service_parity_doctor_dfm_gates_mcad_clash_version_health_and_events() -> TestResult {
    let temp = new_staged_dir("t23-parity")?;
    let service = build_test_service(temp.path(), "read-only", MockBackend::new())?;

    let events: Arc<Mutex<Vec<MakerRunStateEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let events_cb = Arc::clone(&events);
    service.set_run_event_sink(Some(Arc::new(move |ev| {
        if let Ok(mut guard) = events_cb.lock() {
            guard.push(ev);
        }
    })));

    // 1. version
    let ver = service.invoke_tool("owo_maker_version", &json!({}));
    assert!(!ver.is_error, "version failed: {ver:?}");
    let ver_json: Value = serde_json::from_str(&ver.content[0].text).map_err(|e| e.to_string())?;
    assert_eq!(ver_json["binary"], "owo-maker");
    assert_eq!(ver_json["local_only"], true);

    // 2. health
    let health = service.invoke_tool("owo_maker_health", &json!({}));
    assert!(!health.is_error, "health failed: {health:?}");
    let health_json: Value =
        serde_json::from_str(&health.content[0].text).map_err(|e| e.to_string())?;
    assert_eq!(health_json["service"], "maker");
    assert_eq!(health_json["details"]["policy_tier"], "read-only");

    // 3. doctor (shared with CLI)
    let doc = service.invoke_tool("owo_maker_doctor", &json!({}));
    assert!(!doc.is_error, "doctor failed: {doc:?}");
    let doc_json: Value = serde_json::from_str(&doc.content[0].text).map_err(|e| e.to_string())?;
    assert_eq!(doc_json["binary"], "owo-maker");
    assert_eq!(doc_json["toolchains"]["freecad"]["available"], true);
    assert_eq!(
        doc_json["toolchains"]["freecad"]["version"],
        "FreeCAD 1.0.0"
    );

    // 4. dfm_gates (shared with CLI)
    let gates_file = service.config().workspace_root.join("release-gates.toml");
    fs::write(
        &gates_file,
        "schema_version = 1\n\n[[gates]]\nid = \"gate-1\"\nissue = 23\ntitle = \"Proto check\"\nstatus = \"open\"\nblocks_production_release = true\nhold_banner = \"HOLD: Prototype spin only\"\n",
    )
    .map_err(|e| format!("write gates: {e}"))?;
    let gates_proto = service.invoke_tool("owo_maker_dfm_gates", &json!({ "mode": "prototype" }));
    assert!(
        !gates_proto.is_error,
        "dfm_gates prototype failed: {gates_proto:?}"
    );
    let gates_prod = service.invoke_tool("owo_maker_dfm_gates", &json!({ "mode": "production" }));
    assert!(
        gates_prod.is_error,
        "dfm_gates production should fail on open blocking gate"
    );

    // 5. mcad_clash (delegates to mcad_inspect read-only)
    let clash = service.invoke_tool(
        "owo_maker_mcad_clash",
        &json!({ "clash_step_paths": ["a.step", "b.step"], "tolerance_mm3": 0.01 }),
    );
    assert!(!clash.is_error, "mcad_clash failed: {clash:?}");
    let clash_json: Value =
        serde_json::from_str(&clash.content[0].text).map_err(|e| e.to_string())?;
    assert_eq!(clash_json["tool"], "mcad_inspect");

    // Verify metadata-only run state events were emitted and stay strictly <= 4_096 B.
    let captured = events
        .lock()
        .map_err(|_| "lock poisoned".to_owned())?
        .clone();
    assert!(!captured.is_empty());
    for ev in &captured {
        let payload = ev.to_bounded_payload();
        let encoded = serde_json::to_vec(&payload).map_err(|e| e.to_string())?;
        assert!(encoded.len() <= owo_ctl::MAX_EVENT_PAYLOAD_BYTES);
    }
    Ok(())
}

#[test]
fn full_duplex_ctl_daemon_non_blocking_invoke_ping_prepare_and_drain() -> TestResult {
    let temp = new_staged_dir("t23-fd")?;
    let owod_sock = temp.path().join("owod.sock");
    let listener = CtlUnixListener::bind_with_policy(
        &owod_sock,
        PeerAuthPolicy {
            verify_code_signing: true,
            ..PeerAuthPolicy::default()
        },
    )
    .map_err(|e| format!("bind owod.sock: {e}"))?;

    let barrier = Arc::new(Barrier::new(2));
    let service = build_test_service(
        temp.path(),
        "allow",
        MockBackend::with_build_barrier(Arc::clone(&barrier)),
    )?;
    let mut cfg = CtlDaemonConfig::new(
        owod_sock.clone(),
        Some(temp.path().join("control.sock")),
        Some(service.config().approvals_dir.clone()),
    );
    cfg.health_interval = Duration::from_millis(120);
    cfg.backoff = BackoffConfig {
        initial_ms: 50,
        max_ms: 200,
        jitter_pct: 0,
    };

    let handle = spawn_ctl_daemon(Arc::clone(&service), cfg);
    let (session, reg_params) = accept_hello_and_register(&listener)?;
    assert_eq!(reg_params["service_id"], "maker");
    assert_eq!(
        reg_params["abilities"]["commands"].as_array().map(Vec::len),
        Some(25)
    );

    let mut stream = session.into_inner();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| e.to_string())?;

    // Start a slow `maker.mcad_build` command.invoke (blocks on barrier).
    let mut invoke_params = Map::new();
    invoke_params.insert(
        "command".to_owned(),
        Value::String("maker.mcad_build".to_owned()),
    );
    invoke_params.insert(
        "arguments".to_owned(),
        json!({ "target": "terminal", "output_dir": "out" }),
    );
    write_frame(
        &mut stream,
        &Envelope::Req {
            id: 2,
            method: "command.invoke".to_owned(),
            params: invoke_params,
        },
        owo_ctl::MAX_FRAME_BYTES,
    )
    .map_err(|e| format!("write command.invoke: {e}"))?;

    // Wait until the worker thread is actively inside mcad_build (ActiveJobGuard held).
    barrier.wait();

    // While mcad_build is blocked, ping -> pong MUST respond immediately (no head-of-line blocking).
    write_frame(
        &mut stream,
        &Envelope::Ping { ts_ms: 4242 },
        owo_ctl::MAX_FRAME_BYTES,
    )
    .map_err(|e| format!("write ping: {e}"))?;
    let mut got_pong = false;
    for _ in 0..16 {
        let env = read_frame(&mut stream, owo_ctl::MAX_FRAME_BYTES).map_err(|e| e.to_string())?;
        if matches!(env, Envelope::Pong { ts_ms: 4242 }) {
            got_pong = true;
            break;
        }
    }
    assert!(
        got_pong,
        "did not receive pong while command.invoke was busy"
    );

    // While mcad_build is active, update.prepare MUST return ready: false with busy_reason.
    let mut prep_params = Map::new();
    prep_params.insert(
        "target_version".to_owned(),
        Value::String("0.2.0".to_owned()),
    );
    write_frame(
        &mut stream,
        &Envelope::Req {
            id: 4,
            method: "update.prepare".to_owned(),
            params: prep_params.clone(),
        },
        owo_ctl::MAX_FRAME_BYTES,
    )
    .map_err(|e| format!("write update.prepare: {e}"))?;
    let prep_busy = read_until_res(&mut stream, 4)?;
    match prep_busy {
        Envelope::ResOk { result, .. } => {
            assert_eq!(result.get("ready"), Some(&Value::Bool(false)));
            assert!(result.get("busy_reason").is_some());
        }
        other => return Err(format!("expected ResOk for update.prepare, got {other:?}")),
    }

    // Release mcad_build and verify it completes cleanly.
    barrier.wait();
    let invoke_res = read_until_res(&mut stream, 2)?;
    match invoke_res {
        Envelope::ResOk { result, .. } => {
            assert_eq!(
                result.get("command").and_then(Value::as_str),
                Some("maker.mcad_build")
            );
            assert_eq!(
                result.get("service_id").and_then(Value::as_str),
                Some("maker")
            );
        }
        other => return Err(format!("expected ResOk for command.invoke, got {other:?}")),
    }

    // Now idle: update.prepare returns ready: true.
    write_frame(
        &mut stream,
        &Envelope::Req {
            id: 6,
            method: "update.prepare".to_owned(),
            params: prep_params,
        },
        owo_ctl::MAX_FRAME_BYTES,
    )
    .map_err(|e| format!("write update.prepare idle: {e}"))?;
    let prep_ready = read_until_res(&mut stream, 6)?;
    match prep_ready {
        Envelope::ResOk { result, .. } => {
            assert_eq!(result.get("ready"), Some(&Value::Bool(true)));
        }
        other => return Err(format!("expected ResOk ready=true, got {other:?}")),
    }

    // update.drain flushes, replies ready/flushed/exiting, and requests shutdown.
    let mut drain_params = Map::new();
    drain_params.insert(
        "target_version".to_owned(),
        Value::String("0.2.0".to_owned()),
    );
    drain_params.insert("deadline_ms".to_owned(), Value::from(2_000u64));
    write_frame(
        &mut stream,
        &Envelope::Req {
            id: 8,
            method: "update.drain".to_owned(),
            params: drain_params,
        },
        owo_ctl::MAX_FRAME_BYTES,
    )
    .map_err(|e| format!("write update.drain: {e}"))?;
    let drain_res = read_until_res(&mut stream, 8)?;
    match drain_res {
        Envelope::ResOk { result, .. } => {
            assert_eq!(result.get("ready"), Some(&Value::Bool(true)));
            assert_eq!(result.get("flushed"), Some(&Value::Bool(true)));
            assert_eq!(result.get("exiting"), Some(&Value::Bool(true)));
        }
        other => return Err(format!("expected ResOk for update.drain, got {other:?}")),
    }
    assert!(handle.state().is_shutdown_requested());
    handle.shutdown_and_join();
    Ok(())
}

#[test]
fn ctl_daemon_secret_rejection_and_approval_token_single_use_binding() -> TestResult {
    let temp = new_staged_dir("t23-sec")?;
    let owod_sock = temp.path().join("owod.sock");
    let listener = CtlUnixListener::bind_with_policy(
        &owod_sock,
        PeerAuthPolicy {
            verify_code_signing: true,
            ..PeerAuthPolicy::default()
        },
    )
    .map_err(|e| format!("bind owod.sock: {e}"))?;

    let service = build_test_service(temp.path(), "prompt-user", MockBackend::new())?;
    let token_store = Arc::new(ApprovalTokenStore::new(
        Duration::from_secs(60),
        Some(service.config().approvals_dir.clone()),
    ));
    let mut cfg = CtlDaemonConfig::new(
        owod_sock.clone(),
        None,
        Some(service.config().approvals_dir.clone()),
    );
    cfg.approval_tokens = Arc::clone(&token_store);
    cfg.backoff = BackoffConfig {
        initial_ms: 50,
        max_ms: 200,
        jitter_pct: 0,
    };

    let handle = spawn_ctl_daemon(Arc::clone(&service), cfg);
    let (session, _) = accept_hello_and_register(&listener)?;
    let peer_audit_token = session.peer().audit_token;
    let mut stream = session.into_inner();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| e.to_string())?;

    // 1. Secret in arguments -> SECRET_REJECTED without echoing secret.
    let secret = ["ghp", "1234567890abcdef1234567890abcdef"].join("_");
    let mut secret_params = Map::new();
    secret_params.insert(
        "command".to_owned(),
        Value::String("maker.mcad_build".to_owned()),
    );
    secret_params.insert(
        "arguments".to_owned(),
        json!({ "target": "terminal", "output_dir": secret }),
    );
    write_frame(
        &mut stream,
        &Envelope::Req {
            id: 2,
            method: "command.invoke".to_owned(),
            params: secret_params,
        },
        owo_ctl::MAX_FRAME_BYTES,
    )
    .map_err(|e| e.to_string())?;
    match read_until_res(&mut stream, 2)? {
        Envelope::ResErr { error, .. } => {
            assert_eq!(error.code, ErrorCode::SecretRejected);
            assert!(!error.message.contains(&secret));
        }
        other => return Err(format!("expected SECRET_REJECTED, got {other:?}")),
    }

    // 2. Write under prompt-user without approval_token -> APPROVAL_REQUIRED with apr_* id.
    let build_args = json!({ "target": "terminal", "output_dir": "out" });
    let mut no_tok = Map::new();
    no_tok.insert(
        "command".to_owned(),
        Value::String("maker.mcad_build".to_owned()),
    );
    no_tok.insert("arguments".to_owned(), build_args.clone());
    write_frame(
        &mut stream,
        &Envelope::Req {
            id: 4,
            method: "command.invoke".to_owned(),
            params: no_tok,
        },
        owo_ctl::MAX_FRAME_BYTES,
    )
    .map_err(|e| e.to_string())?;
    match read_until_res(&mut stream, 4)? {
        Envelope::ResErr { error, .. } => {
            assert_eq!(error.code, ErrorCode::ApprovalRequired);
            let apr_id = error
                .approval_id
                .as_deref()
                .ok_or("missing approval_id on APPROVAL_REQUIRED")?;
            assert!(is_valid_approval_id(apr_id));
        }
        other => return Err(format!("expected APPROVAL_REQUIRED, got {other:?}")),
    }

    // 3. On-disk approval_token bound to (command, canonical_args, peer_audit_token) succeeds once,
    //    then replay fails closed with UNAUTHORIZED.
    let disk_token = token_store
        .write_disk_token("maker.mcad_build", &build_args, &peer_audit_token)
        .map_err(|e| format!("write_disk_token: {e}"))?;

    let mut with_tok = Map::new();
    with_tok.insert(
        "command".to_owned(),
        Value::String("maker.mcad_build".to_owned()),
    );
    with_tok.insert("arguments".to_owned(), build_args);
    with_tok.insert("approval_token".to_owned(), Value::String(disk_token));

    write_frame(
        &mut stream,
        &Envelope::Req {
            id: 6,
            method: "command.invoke".to_owned(),
            params: with_tok.clone(),
        },
        owo_ctl::MAX_FRAME_BYTES,
    )
    .map_err(|e| e.to_string())?;
    match read_until_res(&mut stream, 6)? {
        Envelope::ResOk { result, .. } => {
            assert_eq!(
                result.get("command").and_then(Value::as_str),
                Some("maker.mcad_build")
            );
        }
        other => {
            return Err(format!(
                "expected ResOk with valid approval_token, got {other:?}"
            ));
        }
    }

    // Replay same token -> UNAUTHORIZED.
    write_frame(
        &mut stream,
        &Envelope::Req {
            id: 8,
            method: "command.invoke".to_owned(),
            params: with_tok,
        },
        owo_ctl::MAX_FRAME_BYTES,
    )
    .map_err(|e| e.to_string())?;
    match read_until_res(&mut stream, 8)? {
        Envelope::ResErr { error, .. } => {
            assert_eq!(error.code, ErrorCode::Unauthorized);
        }
        other => {
            return Err(format!(
                "expected UNAUTHORIZED on token replay, got {other:?}"
            ));
        }
    }

    handle.shutdown_and_join();
    Ok(())
}

#[test]
fn ctl_daemon_echo_suppression_local_watcher_and_fast_reconnect() -> TestResult {
    let temp = new_staged_dir("t23-echo")?;
    let owod_sock = temp.path().join("owod.sock");
    let listener = CtlUnixListener::bind_with_policy(
        &owod_sock,
        PeerAuthPolicy {
            verify_code_signing: true,
            ..PeerAuthPolicy::default()
        },
    )
    .map_err(|e| format!("bind owod.sock: {e}"))?;

    let service = build_test_service(temp.path(), "read-only", MockBackend::new())?;
    let mut cfg = CtlDaemonConfig::new(owod_sock.clone(), None, None);
    cfg.backoff = BackoffConfig {
        initial_ms: 500,
        max_ms: 2_000,
        jitter_pct: 0,
    };

    let handle = spawn_ctl_daemon(Arc::clone(&service), cfg);
    let state = handle.state();
    let (session1, _) = accept_hello_and_register(&listener)?;
    let mut stream1 = session1.into_inner();
    stream1
        .set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| e.to_string())?;

    // Duplicate theme.set with same blake3 is echo-suppressed.
    let digest = "a".repeat(64);
    let mut theme_params = Map::new();
    theme_params.insert("preset".to_owned(), Value::String("nord".to_owned()));
    theme_params.insert("blake3".to_owned(), Value::String(digest.clone()));
    for id in [2u64, 4u64] {
        write_frame(
            &mut stream1,
            &Envelope::Req {
                id,
                method: "theme.set".to_owned(),
                params: theme_params.clone(),
            },
            owo_ctl::MAX_FRAME_BYTES,
        )
        .map_err(|e| e.to_string())?;
        let _ = read_until_res(&mut stream1, id)?;
    }
    assert_eq!(state.current_theme(), Some(ThemePreset::Nord));
    assert_eq!(state.theme_update_count(), 1);

    // Duplicate config.changed with same (file, blake3) is echo-suppressed.
    let mut cfg_params = Map::new();
    cfg_params.insert("file".to_owned(), Value::String("maker.toml".to_owned()));
    cfg_params.insert("generation".to_owned(), Value::from(1u64));
    cfg_params.insert("blake3".to_owned(), Value::String("b".repeat(64)));
    cfg_params.insert("changed_keys".to_owned(), json!(["dfm.enabled"]));
    for _ in 0..2 {
        write_frame(
            &mut stream1,
            &Envelope::Notify {
                method: "config.changed".to_owned(),
                seq: None,
                ts_ms: None,
                params: cfg_params.clone(),
            },
            owo_ctl::MAX_FRAME_BYTES,
        )
        .map_err(|e| e.to_string())?;
    }

    // Ping barrier to ensure both notifications have been processed.
    write_frame(
        &mut stream1,
        &Envelope::Ping { ts_ms: 99 },
        owo_ctl::MAX_FRAME_BYTES,
    )
    .map_err(|e| e.to_string())?;
    for _ in 0..16 {
        let env = read_frame(&mut stream1, owo_ctl::MAX_FRAME_BYTES).map_err(|e| e.to_string())?;
        if matches!(env, Envelope::Pong { ts_ms: 99 }) {
            break;
        }
    }
    assert_eq!(state.config_reload_count(), 1);

    // Trigger hub.draining -> fast reconnect within 100..=250 ms.
    let mut hub_drain = Map::new();
    hub_drain.insert(
        "target_version".to_owned(),
        Value::String("0.2.0".to_owned()),
    );
    hub_drain.insert("reason".to_owned(), Value::String("self_update".to_owned()));
    hub_drain.insert("deadline_ms".to_owned(), Value::from(2_000u64));
    hub_drain.insert("reconnect_after_ms".to_owned(), Value::from(100u64));
    hub_drain.insert(
        "handoff_mode".to_owned(),
        Value::String("self_bound".to_owned()),
    );
    write_frame(
        &mut stream1,
        &Envelope::Notify {
            method: "hub.draining".to_owned(),
            seq: None,
            ts_ms: None,
            params: hub_drain,
        },
        owo_ctl::MAX_FRAME_BYTES,
    )
    .map_err(|e| e.to_string())?;
    drop(stream1);

    let reconnected = Arc::new(AtomicBool::new(false));
    let reconnected_flag = Arc::clone(&reconnected);
    let accept_handle = thread::spawn(move || {
        if accept_hello_and_register(&listener).is_ok() {
            reconnected_flag.store(true, Ordering::SeqCst);
        }
    });
    let deadline = Instant::now() + Duration::from_secs(3);
    while !reconnected.load(Ordering::SeqCst) && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(20));
    }
    assert!(
        reconnected.load(Ordering::SeqCst),
        "fast reconnect after hub.draining failed"
    );
    handle.shutdown_and_join();
    let _ = accept_handle.join();
    Ok(())
}

#[test]
fn ctl_daemon_security_halts_on_insecure_socket_permissions_without_retry() -> TestResult {
    let temp = new_staged_dir("t23-halt")?;
    let bad_sock = temp.path().join("owod.sock");
    let _raw = UnixListener::bind(&bad_sock).map_err(|e| format!("bind raw: {e}"))?;
    fs::set_permissions(&bad_sock, fs::Permissions::from_mode(0o644))
        .map_err(|e| format!("chmod 0644: {e}"))?;

    let service = build_test_service(temp.path(), "read-only", MockBackend::new())?;
    let mut cfg = CtlDaemonConfig::new(bad_sock, None, None);
    cfg.backoff = BackoffConfig {
        initial_ms: 50,
        max_ms: 200,
        jitter_pct: 0,
    };

    let handle = spawn_ctl_daemon(service, cfg);
    let state = handle.state();
    let deadline = Instant::now() + Duration::from_secs(3);
    while !state.is_security_halted() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(20));
    }
    assert!(
        state.is_security_halted(),
        "expected SecurityHalted on 0644 owod.sock"
    );
    let diag = state
        .security_diagnostic()
        .ok_or("missing plain-English SecurityHalted diagnostic")?;
    assert!(diag.contains("security violation"));
    handle.shutdown_and_join();
    Ok(())
}

#[test]
fn adopted_launchd_socket_never_unlinks_on_drop_while_self_bound_does() -> TestResult {
    let temp = new_staged_dir("t23-ld")?;

    // 1. Adopted socket: NEVER unlinked on Drop.
    let adopted_path = temp.path().join("adopted.sock");
    let raw_listener = UnixListener::bind(&adopted_path).map_err(|e| format!("bind: {e}"))?;
    {
        let adopted = ControlSocketListener::from_adopted_listener(raw_listener)
            .map_err(|e| format!("from_adopted_listener: {e}"))?;
        assert!(!adopted.owns_socket_file());
        assert!(adopted.path().is_none());
    }
    assert!(
        adopted_path.exists(),
        "adopted launchd socket MUST NOT be unlinked on Drop"
    );

    // 2. Self-bound socket: unlinked on Drop.
    let self_dir = temp.path().join("self");
    let self_path = self_dir.join("control.sock");
    {
        let self_bound = ControlSocketListener::bind_self_bound(&self_path)
            .map_err(|e| format!("bind_self_bound: {e}"))?;
        assert!(self_bound.owns_socket_file());
        assert_eq!(self_bound.path(), Some(self_path.as_path()));
        assert!(self_path.exists());
    }
    assert!(
        !self_path.exists(),
        "self-bound control.sock SHOULD be unlinked on Drop"
    );
    Ok(())
}

#[test]
fn control_socket_listener_restores_blocking_mode_and_exits_cleanly_on_shutdown() -> TestResult {
    let temp = new_staged_dir("t23-blk")?;
    let sock_path = temp.path().join("ctrl").join("control.sock");
    let listener =
        ControlSocketListener::bind_self_bound(&sock_path).map_err(|e| format!("bind: {e}"))?;
    let service = build_test_service(temp.path(), "read-only", MockBackend::new())?;
    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_srv = Arc::clone(&shutdown);
    let svc_srv = Arc::clone(&service);

    let srv_handle = thread::spawn(move || -> TestResult {
        let deadline = Instant::now() + Duration::from_secs(5);
        let (stream, peer) = loop {
            if Instant::now() >= deadline {
                return Err("timed out waiting for accept".to_owned());
            }
            match listener.try_accept_verified() {
                Ok(Some(pair)) => break pair,
                Ok(None) => thread::sleep(Duration::from_millis(10)),
                Err(err) => return Err(format!("accept: {err}")),
            }
        };
        serve_rpc_connection_with_shutdown(stream, &peer, svc_srv.as_ref(), &shutdown_srv, None)
            .map_err(|e| format!("serve_rpc_connection: {e}"))
    });

    let mut client = RpcClient::connect(&sock_path, Duration::from_secs(5))
        .map_err(|e| format!("connect: {e}"))?;
    // Sleep 50ms before sending so a non-blocking stream would immediately fail with WouldBlock.
    thread::sleep(Duration::from_millis(50));
    let p1 = client.ping().map_err(|e| format!("ping 1: {e}"))?;
    assert!(p1.ok);
    thread::sleep(Duration::from_millis(50));
    let p2 = client.ping().map_err(|e| format!("ping 2: {e}"))?;
    assert!(p2.ok);

    // Keep client connected & idle, then signal shutdown: server thread must exit promptly.
    shutdown.store(true, Ordering::SeqCst);
    let join_res = srv_handle
        .join()
        .map_err(|_| "server thread panicked".to_owned())?;
    join_res?;
    drop(client);
    Ok(())
}

#[test]
fn ctl_daemon_streams_large_command_invoke_response_over_nonblocking_uds() -> TestResult {
    let temp = new_staged_dir("t23-big")?;
    let owod_sock = temp.path().join("owod.sock");
    let listener = CtlUnixListener::bind_with_policy(
        &owod_sock,
        PeerAuthPolicy {
            verify_code_signing: true,
            ..PeerAuthPolicy::default()
        },
    )
    .map_err(|e| format!("bind owod.sock: {e}"))?;

    let payload_len = 48 * 1024; // > 32 KiB (exceeds macOS 8 KiB AF_UNIX buffer), <= 256 KiB cap
    let service = build_test_service(
        temp.path(),
        "read-only",
        MockBackend::with_large_status(payload_len),
    )?;
    let mut cfg = CtlDaemonConfig::new(owod_sock, None, None);
    cfg.backoff = BackoffConfig {
        initial_ms: 50,
        max_ms: 200,
        jitter_pct: 0,
    };

    let handle = spawn_ctl_daemon(Arc::clone(&service), cfg);
    let (session, _) = accept_hello_and_register(&listener)?;
    let mut stream = session.into_inner();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| e.to_string())?;

    let mut invoke_params = Map::new();
    invoke_params.insert(
        "command".to_owned(),
        Value::String("maker.status".to_owned()),
    );
    invoke_params.insert("arguments".to_owned(), json!({}));
    write_frame(
        &mut stream,
        &Envelope::Req {
            id: 2,
            method: "command.invoke".to_owned(),
            params: invoke_params,
        },
        owo_ctl::MAX_FRAME_BYTES,
    )
    .map_err(|e| format!("write command.invoke: {e}"))?;

    match read_until_res(&mut stream, 2)? {
        Envelope::ResOk { result, .. } => {
            let blob = result
                .get("output")
                .and_then(|o| o.get("blob"))
                .and_then(Value::as_str)
                .ok_or("missing large blob in command.invoke output")?;
            assert_eq!(blob.len(), payload_len);
        }
        other => return Err(format!("expected ResOk for large response, got {other:?}")),
    }

    handle.shutdown_and_join();
    Ok(())
}

#[test]
fn maker_dfm_gates_rejects_absolute_path_outside_workspace() -> TestResult {
    let temp = new_staged_dir("t23-gates")?;
    let service = build_test_service(temp.path(), "read-only", MockBackend::new())?;

    let outside_dir = temp.path().join("outside");
    fs::create_dir_all(&outside_dir).map_err(|e| format!("mkdir outside: {e}"))?;
    let outside_gates = outside_dir.join("release-gates.toml");
    fs::write(
        &outside_gates,
        "schema_version = 1\n\n[[gates]]\nid = \"gate-1\"\nissue = 23\ntitle = \"Outside\"\nstatus = \"closed\"\nblocks_production_release = false\nhold_banner = \"none\"\n",
    )
    .map_err(|e| format!("write outside gates: {e}"))?;

    let res = service.invoke_tool(
        "owo_maker_dfm_gates",
        &json!({
            "gates_path": outside_gates.display().to_string(),
            "mode": "prototype"
        }),
    );
    assert!(
        res.is_error,
        "maker.dfm_gates MUST reject absolute paths outside workspace_root: {res:?}"
    );
    Ok(())
}

// ============================================================================
// Ticket #39: owo-ctl SemVer 2.0.0 Negotiation, Diagnostics & Metadata Tests
// ============================================================================

fn wait_until(timeout: Duration, mut pred: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if pred() {
            return true;
        }
        thread::sleep(Duration::from_millis(20));
    }
    pred()
}

#[test]
fn t39_unit_hello_params_and_service_describe_and_health_semver() -> TestResult {
    // 1. HelloParams advertises strict SemVer 2.0.0 and MIN_PROTOCOL_VERSION.
    let hello = build_hello_params("0.2.0".to_owned(), 4242, maker_capabilities());
    hello
        .validate()
        .map_err(|e| format!("hello.validate: {e}"))?;
    assert_eq!(hello.protocol, PROTOCOL_NAME);
    assert_eq!(hello.protocol_version, PROTOCOL_VERSION);
    assert_eq!(hello.min_protocol_version, MIN_PROTOCOL_VERSION);
    assert_eq!(hello.role, PeerRole::Product);
    let hello_json = serde_json::to_value(&hello).map_err(|e| format!("serialize hello: {e}"))?;
    assert_eq!(hello_json["protocol_version"], PROTOCOL_VERSION_STR);
    assert_eq!(hello_json["min_protocol_version"], PROTOCOL_VERSION_STR);

    // 2. ServiceDescribeResult serializes protocol_semver when present and omits when None.
    let desc_with = ServiceDescribeResult {
        service: "maker".to_owned(),
        version: "0.2.0".to_owned(),
        protocol_version: SERVICE_RPC_VERSION,
        protocol_semver: Some(SERVICE_RPC_SEMVER.to_owned()),
        tools: Vec::new(),
    };
    let val_with = serde_json::to_value(&desc_with).map_err(|e| format!("ser desc_with: {e}"))?;
    assert_eq!(val_with["protocol_semver"], SERVICE_RPC_SEMVER);

    let desc_without = ServiceDescribeResult {
        service: "maker".to_owned(),
        version: "0.2.0".to_owned(),
        protocol_version: SERVICE_RPC_VERSION,
        protocol_semver: None,
        tools: Vec::new(),
    };
    let val_without =
        serde_json::to_value(&desc_without).map_err(|e| format!("ser desc_without: {e}"))?;
    assert!(
        val_without.get("protocol_semver").is_none(),
        "protocol_semver must be omitted when None"
    );
    let roundtrip: ServiceDescribeResult =
        serde_json::from_value(val_without).map_err(|e| format!("de legacy desc: {e}"))?;
    assert_eq!(roundtrip.protocol_semver, None);

    // 3. MakerService::build_health_result & describe() report SemVer metadata accurately.
    let temp = new_staged_dir("t39-unit-health")?;
    let service = build_test_service(temp.path(), "read-only", MockBackend::new())?;

    let disconnected_health = service.build_health_result();
    assert_eq!(
        disconnected_health.details["owo_ctl_protocol_semver"],
        PROTOCOL_VERSION_STR
    );
    assert!(
        disconnected_health
            .details
            .get("negotiated_protocol_semver")
            .is_none(),
        "negotiated_protocol_semver must be omitted while disconnected"
    );

    service.set_negotiated_protocol_semver(Some("2.0.0".to_owned()));
    let connected_health = service.build_health_result();
    assert_eq!(
        connected_health.details["owo_ctl_protocol_semver"],
        PROTOCOL_VERSION_STR
    );
    assert_eq!(
        connected_health.details["negotiated_protocol_semver"],
        "2.0.0"
    );

    service.set_negotiated_protocol_semver(None);
    assert!(
        service
            .build_health_result()
            .details
            .get("negotiated_protocol_semver")
            .is_none()
    );

    let peer = owo_maker_ipc::PeerCredentials {
        uid: 0,
        gid: 0,
        pid: Some(1),
        pidversion: 1,
        audit_token: owo_ctl::INVALID_AUDIT_TOKEN,
        code_signing: None,
    };
    let described = service
        .describe(&peer)
        .map_err(|e| format!("describe: {e}"))?;
    assert_eq!(described.protocol_version, SERVICE_RPC_VERSION);
    assert_eq!(
        described.protocol_semver.as_deref(),
        Some(SERVICE_RPC_SEMVER)
    );

    // 4. Fresh CtlDaemonState starts empty.
    let state = CtlDaemonState::new();
    assert_eq!(state.negotiated_protocol_semver(), None);
    assert!(state.server_capabilities().is_empty());
    assert_eq!(state.version_mismatch_diagnostic(), None);
    Ok(())
}

#[test]
fn t39_integration_hello_negotiates_compatible_minor_and_clears_on_disconnect() -> TestResult {
    let temp = new_staged_dir("t39-compat")?;
    let sock_path = temp.path().join("owod.sock");
    let listener = CtlUnixListener::bind_with_policy(&sock_path, PeerAuthPolicy::default())
        .map_err(|e| format!("bind owod.sock: {e}"))?;

    let service = build_test_service(temp.path(), "read-only", MockBackend::new())?;
    let mut cfg = CtlDaemonConfig::new(sock_path.clone(), None, None);
    cfg.peer_auth_policy = PeerAuthPolicy::default();
    cfg.health_interval = Duration::from_secs(60);
    cfg.backoff = BackoffConfig {
        initial_ms: 50,
        max_ms: 200,
        jitter_pct: 0,
    };

    let handle = spawn_ctl_daemon(Arc::clone(&service), cfg);
    let state = handle.state();

    // Server advertises minor-ahead 2.1.0 with min 2.0.0 -> negotiates 2.0.0 cleanly.
    let (stream, peer) = listener
        .accept_verified()
        .map_err(|e| format!("accept_verified: {e}"))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| format!("set_read_timeout: {e}"))?;
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| format!("set_write_timeout: {e}"))?;

    let server_cfg = CtlServerConfig {
        protocol_version: ProtocolVersion::new(2, 1, 0),
        min_protocol_version: ProtocolVersion::new(2, 0, 0),
        capabilities: vec!["registry".to_owned(), "state".to_owned()],
        ..CtlServerConfig::default()
    };

    let mut session = CtlServerSession::new(stream, peer);
    let hello_params = session
        .accept_hello(
            &server_cfg,
            "ses_0123456789abcdef0123456789abcdef".to_owned(),
            HelloSnapshot {
                theme_preset: ThemePreset::OwoBrass,
                config_rev: 1,
            },
        )
        .map_err(|e| format!("accept_hello: {e}"))?;

    assert_eq!(hello_params.protocol_version, PROTOCOL_VERSION);
    assert_eq!(hello_params.min_protocol_version, MIN_PROTOCOL_VERSION);

    // Complete register handshake.
    let reg_env = session
        .recv_envelope()
        .map_err(|e| format!("recv register: {e}"))?;
    let reg_id = match reg_env {
        Envelope::Req { id, method, .. } if method == "register" => id,
        other => return Err(format!("expected register req, got {other:?}")),
    };
    let mut reg_res = Map::new();
    reg_res.insert("registered".to_owned(), Value::Bool(true));
    reg_res.insert("service_id".to_owned(), Value::String("maker".to_owned()));
    reg_res.insert("registry_rev".to_owned(), Value::from(1u64));
    session
        .send_response_ok(reg_id, reg_res)
        .map_err(|e| format!("send register ok: {e}"))?;

    // Wait for CtlDaemonState & MakerService to reflect negotiated SemVer and server capabilities.
    assert!(wait_until(Duration::from_secs(3), || {
        state.negotiated_protocol_semver().as_deref() == Some("2.0.0")
            && !state.server_capabilities().is_empty()
            && service.build_health_result().details["negotiated_protocol_semver"] == "2.0.0"
    }));
    assert_eq!(state.negotiated_protocol_semver().as_deref(), Some("2.0.0"));
    assert_eq!(
        state.server_capabilities(),
        vec!["registry".to_owned(), "state".to_owned()]
    );
    assert_eq!(state.version_mismatch_diagnostic(), None);

    // Drop the server session + listener and shut down; verify disconnect clears state.
    drop(session);
    drop(listener);
    let _ = fs::remove_file(&sock_path);

    assert!(wait_until(Duration::from_secs(3), || {
        state.negotiated_protocol_semver().is_none()
            && state.server_capabilities().is_empty()
            && service
                .build_health_result()
                .details
                .get("negotiated_protocol_semver")
                .is_none()
    }));

    handle.shutdown_and_join();
    Ok(())
}

#[test]
fn t39_integration_unsupported_version_surfaces_diagnostic_and_legacy_fails_closed() -> TestResult {
    let temp = new_staged_dir("t39-mismatch")?;
    let sock_path = temp.path().join("owod.sock");
    let listener = CtlUnixListener::bind_with_policy(&sock_path, PeerAuthPolicy::default())
        .map_err(|e| format!("bind owod.sock: {e}"))?;

    let service = build_test_service(temp.path(), "read-only", MockBackend::new())?;
    let mut cfg = CtlDaemonConfig::new(sock_path.clone(), None, None);
    cfg.peer_auth_policy = PeerAuthPolicy::default();
    cfg.backoff = BackoffConfig {
        initial_ms: 120,
        max_ms: 400,
        jitter_pct: 0,
    };

    let handle = spawn_ctl_daemon(Arc::clone(&service), cfg);
    let state = handle.state();

    // Server demands major 3.0.0 -> accept_hello returns UnsupportedVersion to client.
    let (stream, peer) = listener
        .accept_verified()
        .map_err(|e| format!("accept_verified: {e}"))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| format!("set_read_timeout: {e}"))?;
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| format!("set_write_timeout: {e}"))?;

    let mismatch_cfg = CtlServerConfig {
        protocol_version: ProtocolVersion::new(3, 0, 0),
        min_protocol_version: ProtocolVersion::new(3, 0, 0),
        ..CtlServerConfig::default()
    };

    let mut session = CtlServerSession::new(stream, peer);
    let err = session.accept_hello(
        &mismatch_cfg,
        "ses_0123456789abcdef0123456789abcdef".to_owned(),
        HelloSnapshot {
            theme_preset: ThemePreset::OwoBrass,
            config_rev: 1,
        },
    );
    assert!(err.is_err(), "server must reject 2.0.0 against 3.0.0");
    drop(session);

    assert!(wait_until(Duration::from_secs(3), || {
        state.version_mismatch_diagnostic().is_some()
    }));
    let diag = state
        .version_mismatch_diagnostic()
        .ok_or("expected version_mismatch_diagnostic to be recorded on CtlDaemonState")?;
    assert!(
        diag.contains("3.0.0") && diag.contains("2.0.0") && diag.contains("owo update"),
        "diagnostic should explain client/server versions and upgrade command, got: {diag}"
    );
    assert!(
        !state.is_security_halted(),
        "version mismatch must not permanently trigger SecurityHalted"
    );
    assert_eq!(state.negotiated_protocol_semver(), None);

    // Also test a legacy v1 server omitting negotiated_protocol_version (fails closed cleanly).
    let (mut legacy_stream, _peer) = listener
        .accept_verified()
        .map_err(|e| format!("accept legacy: {e}"))?;
    legacy_stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| format!("set_read_timeout: {e}"))?;
    let env = read_frame(&mut legacy_stream, owo_ctl::MAX_FRAME_BYTES)
        .map_err(|e| format!("read hello: {e}"))?;
    let hello_id = match env {
        Envelope::Req { id, method, .. } if method == "hello" => id,
        other => return Err(format!("expected hello req, got {other:?}")),
    };
    let legacy_res = json!({
        "protocol": "owo-ctl",
        "negotiated_version": 1,
        "daemon_version": "0.1.0",
        "session_id": "ses_0123456789abcdef0123456789abcdef",
        "max_frame_bytes": 262144,
        "ping_interval_ms": 15000,
        "idle_timeout_ms": 45000,
        "capabilities": ["registry"],
        "snapshot": { "theme_preset": "owo_brass", "config_rev": 1 }
    });
    let legacy_map = legacy_res
        .as_object()
        .cloned()
        .ok_or("legacy_res not object")?;
    write_frame(
        &mut legacy_stream,
        &Envelope::ResOk {
            id: hello_id,
            result: legacy_map,
        },
        owo_ctl::MAX_FRAME_BYTES,
    )
    .map_err(|e| format!("write legacy hello res: {e}"))?;
    drop(legacy_stream);

    // Client must stay disconnected (fail closed) without panicking.
    thread::sleep(Duration::from_millis(80));
    assert_eq!(state.negotiated_protocol_semver(), None);

    handle.shutdown_and_join();
    Ok(())
}

#[test]
fn t39_sim_mismatch_backoff_no_tight_spin_then_upgrade_recovery() -> TestResult {
    let temp = new_staged_dir("t39-sim-recovery")?;
    let sock_path = temp.path().join("owod.sock");
    let listener = CtlUnixListener::bind_with_policy(&sock_path, PeerAuthPolicy::default())
        .map_err(|e| format!("bind owod.sock: {e}"))?;

    let service = build_test_service(temp.path(), "read-only", MockBackend::new())?;
    let mut cfg = CtlDaemonConfig::new(sock_path.clone(), None, None);
    cfg.peer_auth_policy = PeerAuthPolicy::default();
    cfg.backoff = BackoffConfig {
        initial_ms: 120,
        max_ms: 500,
        jitter_pct: 0,
    };

    let handle = spawn_ctl_daemon(Arc::clone(&service), cfg);
    let state = handle.state();

    let mismatch_cfg = CtlServerConfig {
        protocol_version: ProtocolVersion::new(3, 0, 0),
        min_protocol_version: ProtocolVersion::new(3, 0, 0),
        ..CtlServerConfig::default()
    };

    // Two consecutive version mismatches must observe reconnect backoff (no tight retry spin).
    let mut mismatch_times = Vec::new();
    for _ in 0..2 {
        let (stream, peer) = listener
            .accept_verified()
            .map_err(|e| format!("accept mismatch: {e}"))?;
        mismatch_times.push(Instant::now());
        let mut session = CtlServerSession::new(stream, peer);
        let _ = session.accept_hello(
            &mismatch_cfg,
            "ses_0123456789abcdef0123456789abcdef".to_owned(),
            HelloSnapshot {
                theme_preset: ThemePreset::OwoBrass,
                config_rev: 1,
            },
        );
    }
    let gap = mismatch_times[1].saturating_duration_since(mismatch_times[0]);
    assert!(
        gap >= Duration::from_millis(90),
        "reconnect after UnsupportedVersion must back off instead of spinning tightly (gap={gap:?})"
    );
    assert!(state.version_mismatch_diagnostic().is_some());

    // Now simulate owod upgrading to compatible 2.0.0 on the next reconnect.
    let (session, _reg_params) = accept_hello_and_register(&listener)?;
    assert!(wait_until(Duration::from_secs(3), || {
        state.negotiated_protocol_semver().as_deref() == Some("2.0.0")
            && state.version_mismatch_diagnostic().is_none()
    }));

    // Simulate owod restart (drop session) and verify clean state reset.
    drop(session);
    drop(listener);
    let _ = fs::remove_file(&sock_path);
    assert!(wait_until(Duration::from_secs(3), || {
        state.negotiated_protocol_semver().is_none() && state.server_capabilities().is_empty()
    }));

    handle.shutdown_and_join();
    Ok(())
}

#[test]
fn t39_fuzz_malformed_hello_result_payloads_fail_closed_zero_panics() -> TestResult {
    let oversized = "2.".to_owned() + &"0".repeat(256) + ".0";
    let cases: Vec<(&str, Value)> = vec![
        ("oversized_semver", Value::String(oversized)),
        ("leading_zero_major", Value::String("02.0.0".to_owned())),
        ("leading_zero_minor", Value::String("2.01.0".to_owned())),
        (
            "prerelease_garbage",
            Value::String("2.0.0-rc.1+build".to_owned()),
        ),
        ("major_mismatch_3", Value::String("3.0.0".to_owned())),
        ("major_mismatch_1", Value::String("1.0.0".to_owned())),
        ("non_string_int", json!(2)),
        ("empty_string", Value::String(String::new())),
        ("nul_byte", Value::String("2.0.0\0".to_owned())),
    ];

    let hello = build_hello_params("0.2.0".to_owned(), 1234, maker_capabilities());
    let run_handshake_with = |make_reply: Box<
        dyn FnOnce(u64) -> Result<Envelope, String> + Send,
    >|
     -> Result<Result<owo_ctl::HelloResult, CtlError>, String> {
        let (client_stream, mut server_stream) =
            std::os::unix::net::UnixStream::pair().map_err(|e| format!("socketpair: {e}"))?;
        let peer = VerifiedPeer {
            euid: 0,
            egid: 0,
            pid: 1,
            pidversion: 1,
            audit_token: owo_ctl::INVALID_AUDIT_TOKEN,
            code_signing: None,
            origin: owo_ctl::CallerOrigin::LocalCli,
        };
        let mut client = CtlClient::from_stream(client_stream, peer);
        let server_thread = thread::spawn(move || -> Result<(), String> {
            let env = read_frame(&mut server_stream, owo_ctl::MAX_FRAME_BYTES)
                .map_err(|e| format!("server read: {e}"))?;
            let id = match env {
                Envelope::Req { id, .. } => id,
                other => return Err(format!("expected req, got {other:?}")),
            };
            let reply = make_reply(id)?;
            write_frame(&mut server_stream, &reply, owo_ctl::MAX_FRAME_BYTES)
                .map_err(|e| format!("server write: {e}"))
        });
        let res = client.handshake(&hello);
        let _ = server_thread.join();
        Ok(res)
    };

    for (label, bad_ver) in cases {
        let res = run_handshake_with(Box::new(move |id| {
            let result_val = json!({
                "protocol": "owo-ctl",
                "negotiated_protocol_version": bad_ver,
                "server_protocol_version": "3.0.0",
                "server_min_protocol_version": "3.0.0",
                "protocol_compat": ProtocolCompat::Incompatible,
                "daemon_version": "0.2.0",
                "session_id": "ses_0123456789abcdef0123456789abcdef",
                "max_frame_bytes": 262144,
                "ping_interval_ms": 15000,
                "idle_timeout_ms": 45000,
                "capabilities": ["registry"],
                "snapshot": { "theme_preset": "owo_brass", "config_rev": 1 }
            });
            let map = result_val.as_object().cloned().ok_or("not object")?;
            Ok(Envelope::ResOk { id, result: map })
        }))?;
        assert!(
            res.is_err(),
            "fuzz case '{label}' must fail closed, got Ok({res:?})"
        );
        if label == "major_mismatch_3" {
            assert!(
                matches!(res, Err(CtlError::UnsupportedVersion(_))),
                "major_mismatch_3 should return CtlError::UnsupportedVersion, got {res:?}"
            );
        }
    }

    let remote_res = run_handshake_with(Box::new(|id| {
        Ok(Envelope::ResErr {
            id,
            error: ErrorObject::new(ErrorCode::UnsupportedVersion, "major version mismatch"),
        })
    }))?;
    assert!(matches!(
        remote_res,
        Err(CtlError::Remote(ref obj)) if obj.code == ErrorCode::UnsupportedVersion
    ));
    Ok(())
}

#[test]
fn t56_lifecycle_capability_and_close_windows_keeps_daemon_active() -> TestResult {
    assert!(
        maker_capabilities().iter().any(|c| c == "lifecycle"),
        "maker_capabilities must advertise standard 'lifecycle' capability"
    );

    let temp = new_staged_dir("t56-close")?;
    let owod_sock = temp.path().join("owod.sock");
    let listener = CtlUnixListener::bind_with_policy(
        &owod_sock,
        PeerAuthPolicy {
            verify_code_signing: true,
            ..PeerAuthPolicy::default()
        },
    )
    .map_err(|e| format!("bind owod.sock: {e}"))?;

    let service = build_test_service(temp.path(), "read-only", MockBackend::new())?;
    let mut cfg = CtlDaemonConfig::new(owod_sock.clone(), None, None);
    cfg.backoff = BackoffConfig {
        initial_ms: 50,
        max_ms: 200,
        jitter_pct: 0,
    };

    let handle = spawn_ctl_daemon(Arc::clone(&service), cfg);
    let (session, reg_params) = accept_hello_and_register(&listener)?;
    let reg_caps = reg_params
        .get("capabilities")
        .and_then(Value::as_array)
        .ok_or("register missing capabilities array")?;
    assert!(
        reg_caps.iter().any(|cap| cap.as_str() == Some("lifecycle")),
        "register must advertise 'lifecycle' capability: {reg_caps:?}"
    );
    let mut stream = session.into_inner();

    // Valid surface target -> { closed_count: 0 }.
    for (req_id, params_val) in [
        (101u64, json!({ "surface": "maker" })),
        (102u64, json!({ "surface": "maker", "all": false })),
        (103u64, json!({ "all": true })),
    ] {
        let params = params_val
            .as_object()
            .cloned()
            .ok_or("params must be object")?;
        write_frame(
            &mut stream,
            &Envelope::Req {
                id: req_id,
                method: "lifecycle.close_windows".to_owned(),
                params,
            },
            owo_ctl::MAX_FRAME_BYTES,
        )
        .map_err(|e| format!("write lifecycle.close_windows #{req_id}: {e}"))?;
        match read_until_res(&mut stream, req_id)? {
            Envelope::ResOk { result, .. } => {
                assert_eq!(result.get("closed_count"), Some(&json!(0)));
            }
            other => {
                return Err(format!(
                    "expected ResOk for lifecycle.close_windows #{req_id}, got {other:?}"
                ));
            }
        }
    }

    // Invalid shapes fail closed with INVALID_PARAMS and keep daemon active.
    for (idx, bad_val) in [
        json!({}),
        json!({ "all": false }),
        json!({ "surface": "maker", "all": true }),
        json!({ "surface": "BAD SPACE" }),
        json!({ "all": true, "extra": 1 }),
    ]
    .into_iter()
    .enumerate()
    {
        let req_id = 110 + idx as u64;
        let params = bad_val
            .as_object()
            .cloned()
            .ok_or("bad params must be object")?;
        write_frame(
            &mut stream,
            &Envelope::Req {
                id: req_id,
                method: "lifecycle.close_windows".to_owned(),
                params,
            },
            owo_ctl::MAX_FRAME_BYTES,
        )
        .map_err(|e| format!("write bad lifecycle.close_windows #{req_id}: {e}"))?;
        match read_until_res(&mut stream, req_id)? {
            Envelope::ResErr { error, .. } => {
                assert_eq!(error.code, ErrorCode::InvalidParams);
            }
            other => {
                return Err(format!(
                    "expected InvalidParams for bad lifecycle.close_windows #{req_id}, got {other:?}"
                ));
            }
        }
    }

    assert!(!handle.state().is_shutdown_requested());
    // Confirm daemon session is still live via Ping/Pong.
    write_frame(
        &mut stream,
        &Envelope::Ping { ts_ms: 56_001 },
        owo_ctl::MAX_FRAME_BYTES,
    )
    .map_err(|e| format!("write ping: {e}"))?;
    let mut got_pong = false;
    for _ in 0..32 {
        let env = read_frame(&mut stream, owo_ctl::MAX_FRAME_BYTES)
            .map_err(|e| format!("read pong: {e}"))?;
        if matches!(env, Envelope::Pong { ts_ms: 56_001 }) {
            got_pong = true;
            break;
        }
    }
    assert!(
        got_pong,
        "daemon must stay alive after lifecycle.close_windows"
    );
    handle.shutdown_and_join();
    Ok(())
}

#[test]
fn t56_lifecycle_quit_ack_before_exit_and_invalid_params_fail_closed() -> TestResult {
    let temp = new_staged_dir("t56-quit")?;
    let owod_sock = temp.path().join("owod.sock");
    let listener = CtlUnixListener::bind_with_policy(
        &owod_sock,
        PeerAuthPolicy {
            verify_code_signing: true,
            ..PeerAuthPolicy::default()
        },
    )
    .map_err(|e| format!("bind owod.sock: {e}"))?;

    let service = build_test_service(temp.path(), "read-only", MockBackend::new())?;
    let mut cfg = CtlDaemonConfig::new(owod_sock.clone(), None, None);
    cfg.backoff = BackoffConfig {
        initial_ms: 50,
        max_ms: 200,
        jitter_pct: 0,
    };

    let handle = spawn_ctl_daemon(Arc::clone(&service), cfg);
    let (session, _) = accept_hello_and_register(&listener)?;
    let mut stream = session.into_inner();

    // Invalid lifecycle.quit payloads fail closed without triggering shutdown.
    let too_long_reason = "r".repeat(129);
    for (idx, bad_val) in [
        json!({ "deadline_ms": 499 }),
        json!({ "deadline_ms": 60_001 }),
        json!({ "reason": "" }),
        json!({ "reason": too_long_reason }),
        json!({ "unknown": true }),
    ]
    .into_iter()
    .enumerate()
    {
        let req_id = 200 + idx as u64;
        let params = bad_val
            .as_object()
            .cloned()
            .ok_or("bad quit params must be object")?;
        write_frame(
            &mut stream,
            &Envelope::Req {
                id: req_id,
                method: "lifecycle.quit".to_owned(),
                params,
            },
            owo_ctl::MAX_FRAME_BYTES,
        )
        .map_err(|e| format!("write bad lifecycle.quit #{req_id}: {e}"))?;
        match read_until_res(&mut stream, req_id)? {
            Envelope::ResErr { error, .. } => {
                assert_eq!(error.code, ErrorCode::InvalidParams);
            }
            other => {
                return Err(format!(
                    "expected InvalidParams for bad lifecycle.quit #{req_id}, got {other:?}"
                ));
            }
        }
        assert!(
            !handle.state().is_shutdown_requested(),
            "invalid lifecycle.quit #{req_id} must not flip shutdown"
        );
    }

    // Valid lifecycle.quit flushes { accepted: true, exiting: true } before shutdown flips.
    let quit_params = json!({ "reason": "component.stop", "deadline_ms": 2_000 })
        .as_object()
        .cloned()
        .ok_or("quit params must be object")?;
    write_frame(
        &mut stream,
        &Envelope::Req {
            id: 250,
            method: "lifecycle.quit".to_owned(),
            params: quit_params,
        },
        owo_ctl::MAX_FRAME_BYTES,
    )
    .map_err(|e| format!("write lifecycle.quit: {e}"))?;

    match read_until_res(&mut stream, 250)? {
        Envelope::ResOk { result, .. } => {
            assert_eq!(result.get("accepted"), Some(&Value::Bool(true)));
            assert_eq!(result.get("exiting"), Some(&Value::Bool(true)));
        }
        other => return Err(format!("expected ResOk for lifecycle.quit, got {other:?}")),
    }

    assert!(
        wait_until(Duration::from_secs(3), || {
            handle.state().is_shutdown_requested()
        }),
        "shutdown flag must flip after lifecycle.quit ACK is flushed"
    );
    handle.shutdown_and_join();
    Ok(())
}

#[test]
fn t56_lifecycle_quit_preserves_adopted_launchd_socket_and_exits_cleanly() -> TestResult {
    let temp = new_staged_dir("t56-launchd")?;
    let owod_sock = temp.path().join("owod.sock");
    let control_sock = temp.path().join("control.sock");
    let owod_listener = CtlUnixListener::bind_with_policy(
        &owod_sock,
        PeerAuthPolicy {
            verify_code_signing: true,
            ..PeerAuthPolicy::default()
        },
    )
    .map_err(|e| format!("bind owod.sock: {e}"))?;

    // Simulate a launchd-owned socket (KeepAlive=false) adopted via launch_activate_socket.
    let raw_control = std::os::unix::net::UnixListener::bind(&control_sock)
        .map_err(|e| format!("bind launchd control.sock: {e}"))?;
    let adopted = owo_maker_ipc::ControlSocketListener::from_adopted_listener(raw_control)
        .map_err(|e| format!("adopt listener: {e}"))?;
    assert!(!adopted.owns_socket_file());

    let service = build_test_service(temp.path(), "read-only", MockBackend::new())?;
    let ctl_state = Arc::new(owo_maker_ipc::CtlDaemonState::new());
    let mut cfg = CtlDaemonConfig::new(owod_sock.clone(), None, None);
    cfg.backoff = BackoffConfig {
        initial_ms: 50,
        max_ms: 200,
        jitter_pct: 0,
    };

    let server_thread = thread::spawn(move || -> Result<(), String> {
        let (session, _) = accept_hello_and_register(&owod_listener)?;
        let mut stream = session.into_inner();
        write_frame(
            &mut stream,
            &Envelope::Req {
                id: 300,
                method: "lifecycle.quit".to_owned(),
                params: Map::new(),
            },
            owo_ctl::MAX_FRAME_BYTES,
        )
        .map_err(|e| format!("write lifecycle.quit: {e}"))?;
        match read_until_res(&mut stream, 300)? {
            Envelope::ResOk { result, .. }
                if result.get("accepted") == Some(&Value::Bool(true))
                    && result.get("exiting") == Some(&Value::Bool(true)) =>
            {
                Ok(())
            }
            other => Err(format!("expected lifecycle.quit ACK, got {other:?}")),
        }
    });

    let exit_code: i32 = thread::scope(|scope| {
        let svc_ref = service.as_ref();
        let state_ref = Arc::clone(&ctl_state);
        scope.spawn(move || {
            owo_maker_ipc::run_ctl_reconnect_loop_ref(svc_ref, cfg, state_ref);
        });
        let deadline = Instant::now() + Duration::from_secs(5);
        while !ctl_state.is_shutdown_requested() && Instant::now() < deadline {
            let _ = owo_maker_ipc::wait_ready(
                adopted.as_raw_fd(),
                owo_maker_ipc::PollInterest::Readable,
                Duration::from_millis(50),
            );
        }
        if ctl_state.is_shutdown_requested() {
            0
        } else {
            ctl_state.request_shutdown();
            1
        }
    });
    drop(adopted);

    let server_res = server_thread
        .join()
        .map_err(|_| "server thread panicked".to_owned())?;
    server_res?;
    assert_eq!(exit_code, 0);
    assert!(
        control_sock.exists(),
        "launchd-owned socket must remain on disk after graceful lifecycle.quit"
    );
    Ok(())
}

#[test]
fn t56_sim_and_fuzz_lifecycle_payloads_under_burst_zero_panics() -> TestResult {
    let temp = new_staged_dir("t56-fuzz")?;
    let owod_sock = temp.path().join("owod.sock");
    let listener = CtlUnixListener::bind_with_policy(
        &owod_sock,
        PeerAuthPolicy {
            verify_code_signing: true,
            ..PeerAuthPolicy::default()
        },
    )
    .map_err(|e| format!("bind owod.sock: {e}"))?;

    let service = build_test_service(temp.path(), "read-only", MockBackend::new())?;
    let mut cfg = CtlDaemonConfig::new(owod_sock.clone(), None, None);
    cfg.backoff = BackoffConfig {
        initial_ms: 50,
        max_ms: 200,
        jitter_pct: 0,
    };

    let handle = spawn_ctl_daemon(Arc::clone(&service), cfg);
    let (session, _) = accept_hello_and_register(&listener)?;
    let mut stream = session.into_inner();

    // Fuzz malformed inputs on both lifecycle methods: zero panics, zero unintended shutdowns.
    let oversized_surface = "!".repeat(131_072);
    let fuzz_cases: [(&str, Value); 9] = [
        ("lifecycle.close_windows", json!({ "surface": "" })),
        ("lifecycle.close_windows", json!({ "surface": "a\0b" })),
        (
            "lifecycle.close_windows",
            json!({ "surface": oversized_surface }),
        ),
        ("lifecycle.close_windows", json!({ "all": "yes" })),
        ("lifecycle.close_windows", json!({ "surface": 42 })),
        ("lifecycle.quit", json!({ "deadline_ms": 0 })),
        ("lifecycle.quit", json!({ "deadline_ms": -5 })),
        ("lifecycle.quit", json!({ "reason": 123 })),
        ("lifecycle.quit", json!({ "reason": "x".repeat(512) })),
    ];
    for (idx, (method, payload)) in fuzz_cases.into_iter().enumerate() {
        let id = 400 + idx as u64;
        let params = payload
            .as_object()
            .cloned()
            .ok_or("fuzz payload must be object")?;
        write_frame(
            &mut stream,
            &Envelope::Req {
                id,
                method: method.to_owned(),
                params,
            },
            owo_ctl::MAX_FRAME_BYTES,
        )
        .map_err(|e| format!("write fuzz #{id}: {e}"))?;
        match read_until_res(&mut stream, id)? {
            Envelope::ResErr { error, .. } => assert_eq!(error.code, ErrorCode::InvalidParams),
            other => {
                return Err(format!(
                    "expected InvalidParams for fuzz #{id}, got {other:?}"
                ));
            }
        }
    }
    assert!(!handle.state().is_shutdown_requested());

    // Sim burst: 16 back-to-back close_windows + final lifecycle.quit ACK.
    for burst_id in 500u64..516 {
        let params = json!({ "all": true })
            .as_object()
            .cloned()
            .ok_or("burst params")?;
        write_frame(
            &mut stream,
            &Envelope::Req {
                id: burst_id,
                method: "lifecycle.close_windows".to_owned(),
                params,
            },
            owo_ctl::MAX_FRAME_BYTES,
        )
        .map_err(|e| format!("write burst #{burst_id}: {e}"))?;
    }
    for burst_id in 500u64..516 {
        match read_until_res(&mut stream, burst_id)? {
            Envelope::ResOk { result, .. } => {
                assert_eq!(result.get("closed_count"), Some(&json!(0)));
            }
            other => return Err(format!("burst #{burst_id} expected ResOk, got {other:?}")),
        }
    }
    write_frame(
        &mut stream,
        &Envelope::Req {
            id: 599,
            method: "lifecycle.quit".to_owned(),
            params: Map::new(),
        },
        owo_ctl::MAX_FRAME_BYTES,
    )
    .map_err(|e| format!("write final quit: {e}"))?;
    match read_until_res(&mut stream, 599)? {
        Envelope::ResOk { result, .. } => {
            assert_eq!(result.get("accepted"), Some(&Value::Bool(true)));
            assert_eq!(result.get("exiting"), Some(&Value::Bool(true)));
        }
        other => return Err(format!("final quit expected ResOk, got {other:?}")),
    }
    assert!(wait_until(Duration::from_secs(3), || {
        handle.state().is_shutdown_requested()
    }));
    handle.shutdown_and_join();
    Ok(())
}

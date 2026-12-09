//! Integration tests for Ticket #26:
//! 1. Live `StateTable` publishing (`state.publish`) across MCAD, ECAD, Blender, DFM, and fab-pack
//!    jobs with canonical `SummaryState` transitions (`idle -> working -> happy/alert`, `sleeping`
//!    on drain/idle exit), bounded `<= 4_096` B payloads, `RULE-036` secret scanning, and Bambu
//!    `.3mf` print-handoff metadata.
//! 2. Brokered `maker.toml` config sync (`event.subscribe` `config.maker.changed` + `config.get`
//!    hydration & live updates, `(file, blake3)` echo suppression, fail-closed rejection of
//!    `local_only = false` and `dfm.allow_cloud_upload = true`, and Pillar 1 local fallback).
//! 3. Unified `owod` approval store backend (`OwodApprovalBackend`) with automatic Pillar 1 local
//!    `<approval_id>.json` fallback preserving all Pillar 5 invariants.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

use owo_cad_fs::{StagedTempDir, resolve_staging_root};
use owo_cad_mcp::{CadToolBackend, ServerConfig, ToolDomainError};
use owo_ctl::{
    BackoffConfig, ConfigGetResult, CtlServerSession, CtlUnixListener, Envelope, ErrorCode,
    ErrorObject, HelloSnapshot, MAX_STATE_PAYLOAD_BYTES, PeerAuthPolicy,
    ServerConfig as CtlServerConfig, StatePublishParams, SummaryState, ThemePreset, read_frame,
    write_frame,
};
use owo_maker_ipc::{
    ApprovalAction, ApprovalBackend, ApprovalDecision, ApprovalStatus, ApprovalStore,
    CtlDaemonConfig, CtlDaemonState, FreecadStatus, MakerService, MakerServiceConfig,
    OwodApprovalBackend, maker_capabilities, run_ctl_reconnect_loop_ref, spawn_ctl_daemon,
};
use serde_json::{Map, Value, json};

type TestResult = Result<(), String>;

struct ScriptedBackend {
    block_tool: Option<(String, Arc<Barrier>)>,
}

impl ScriptedBackend {
    fn new() -> Self {
        Self { block_tool: None }
    }

    fn blocking(tool: &str, barrier: Arc<Barrier>) -> Self {
        Self {
            block_tool: Some((tool.to_owned(), barrier)),
        }
    }
}

impl CadToolBackend for ScriptedBackend {
    fn call_tool(
        &self,
        tool_name: &str,
        arguments: &Value,
        config: &ServerConfig,
    ) -> Result<Value, ToolDomainError> {
        if let Some((ref target, ref barrier)) = self.block_tool
            && target == tool_name
        {
            barrier.wait();
            barrier.wait();
        }
        if tool_name == "fab_pack_bambu" {
            let out_dir = arguments
                .get("output_dir")
                .and_then(Value::as_str)
                .unwrap_or("out/bambu");
            let target_name = arguments
                .get("target_name")
                .and_then(Value::as_str)
                .unwrap_or("enclosure");
            let revision = arguments
                .get("revision")
                .and_then(Value::as_str)
                .unwrap_or("rev1");
            let preset = arguments
                .get("preset")
                .and_then(Value::as_str)
                .unwrap_or("gate1_coupon_plate");
            return Ok(json!({
                "ok": true,
                "target_name": target_name,
                "revision": revision,
                "profile": preset,
                "output_dir": config.workspace_root.join(out_dir).display().to_string(),
                "output_3mf": config.workspace_root.join(out_dir).join(format!("{target_name}-{revision}.3mf")).display().to_string(),
                "output_step": config.workspace_root.join(out_dir).join(format!("{target_name}-{revision}.step")).display().to_string(),
                "manifest_sha256": "a".repeat(64),
            }));
        }
        Ok(json!({
            "ok": true,
            "tool": tool_name,
            "args": arguments,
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

fn build_service<B: CadToolBackend>(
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
    let approvals_dir = root.join("local-approvals");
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
        .map_err(|e| format!("read register: {e}"))?;
    let (reg_id, reg_params) = match reg_env {
        Envelope::Req { id, method, params } if method == "register" => (id, params),
        other => return Err(format!("expected register req, got {other:?}")),
    };
    let mut result = Map::new();
    result.insert("registered".to_owned(), Value::Bool(true));
    result.insert("service_id".to_owned(), Value::String("maker".to_owned()));
    result.insert("registry_rev".to_owned(), Value::from(1u64));
    session
        .send_response_ok(reg_id, result)
        .map_err(|e| format!("write register ok: {e}"))?;
    Ok((session, reg_params))
}

fn new_staged_dir(prefix: &str) -> Result<StagedTempDir, String> {
    let staging_root = resolve_staging_root(Path::new(env!("CARGO_MANIFEST_DIR")))
        .map_err(|e| format!("resolve_staging_root: {e}"))?;
    StagedTempDir::create(&staging_root, prefix).map_err(|e| format!("StagedTempDir: {e}"))
}

fn parse_state_publish(env: &Envelope) -> Option<StatePublishParams> {
    match env {
        Envelope::Notify { method, params, .. } | Envelope::Req { method, params, .. }
            if method == "state.publish" =>
        {
            serde_json::from_value(Value::Object(params.clone())).ok()
        }
        _ => None,
    }
}

fn wait_for_state_publish<F>(
    stream: &mut std::os::unix::net::UnixStream,
    timeout: Duration,
    label: &str,
    mut pred: F,
) -> Result<StatePublishParams, String>
where
    F: FnMut(&StatePublishParams) -> bool,
{
    let deadline = Instant::now() + timeout;
    let mut seen: Vec<String> = Vec::new();
    while Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let _ = stream.set_read_timeout(Some(remaining.min(Duration::from_millis(250))));
        match read_frame(stream, owo_ctl::MAX_FRAME_BYTES) {
            Ok(env) => {
                if let Some(sp) = parse_state_publish(&env) {
                    sp.validate()
                        .map_err(|e| format!("invalid state.publish: {e}"))?;
                    let encoded = serde_json::to_vec(&sp.payload)
                        .map_err(|e| format!("encode payload: {e}"))?;
                    if encoded.len() > MAX_STATE_PAYLOAD_BYTES {
                        return Err(format!(
                            "state.publish payload {} B > {MAX_STATE_PAYLOAD_BYTES} B",
                            encoded.len()
                        ));
                    }
                    if pred(&sp) {
                        return Ok(sp);
                    }
                    seen.push(format!(
                        "{:?}({})",
                        sp.summary_state,
                        Value::Object(sp.payload)
                    ));
                }
            }
            Err(_) => continue,
        }
    }
    Err(format!(
        "timed out waiting for matching state.publish frame ({label}); seen={seen:?}"
    ))
}

#[test]
fn state_publish_tracks_domains_bambu_handoff_alerts_and_sleeping() -> TestResult {
    assert!(
        maker_capabilities().iter().any(|c| c == "state.publish"),
        "maker_capabilities must advertise state.publish"
    );

    let staging = new_staged_dir("t26-state")?;
    let root = staging.path();
    let owod_sock = root.join("owod.sock");
    let listener = CtlUnixListener::bind_with_policy(&owod_sock, PeerAuthPolicy::default())
        .map_err(|e| format!("bind owod.sock: {e}"))?;

    let barrier = Arc::new(Barrier::new(2));
    let backend = ScriptedBackend::blocking("mcad_build", Arc::clone(&barrier));
    let service = build_service(root, "allow", backend)?;

    let mut cfg = CtlDaemonConfig::new(owod_sock, None, Some(root.join("local-approvals")));
    cfg.peer_auth_policy = PeerAuthPolicy::default();
    cfg.backoff = BackoffConfig {
        initial_ms: 25,
        max_ms: 100,
        jitter_pct: 10,
    };
    cfg.state_debounce = Duration::from_millis(10);

    let handle = spawn_ctl_daemon(Arc::clone(&service), cfg);
    let state = handle.state();
    let (session, _reg) = accept_hello_and_register(&listener)?;
    let mut stream = session.into_inner();

    // 1. Initial idle state published on connect.
    let initial =
        wait_for_state_publish(&mut stream, Duration::from_secs(3), "initial idle", |sp| {
            sp.service_id == "maker"
                && sp.key == "status"
                && sp.summary_state == Some(SummaryState::Idle)
        })?;
    assert_eq!(
        initial.payload.get("summary_state").and_then(Value::as_str),
        Some("idle")
    );

    // 2. Active MCAD job transitions idle -> working -> happy.
    let svc_build = Arc::clone(&service);
    let build_thread = thread::spawn(move || {
        svc_build.invoke_tool(
            "owo_maker_mcad_build",
            &json!({
                "target": "pad",
                "output_dir": "out"
            }),
        )
    });

    // Wait until mcad_build hits barrier (in-flight).
    barrier.wait();
    let working = wait_for_state_publish(&mut stream, Duration::from_secs(3), "working", |sp| {
        sp.summary_state == Some(SummaryState::Working)
    })?;
    assert!(
        working
            .payload
            .get("active_jobs")
            .and_then(|v| v.get("count"))
            .and_then(Value::as_u64)
            .unwrap_or(0)
            >= 1
    );

    // Release mcad_build to complete.
    barrier.wait();
    let build_res = build_thread
        .join()
        .map_err(|_| "build thread panicked".to_owned())?;
    assert!(!build_res.is_error, "mcad_build failed: {build_res:?}");

    let happy = wait_for_state_publish(
        &mut stream,
        Duration::from_secs(3),
        "happy mcad_build",
        |sp| sp.summary_state == Some(SummaryState::Happy),
    )?;
    assert_eq!(
        happy
            .payload
            .get("latest_run")
            .and_then(|r| r.get("wire_tool"))
            .and_then(Value::as_str),
        Some("owo_maker_mcad_build")
    );

    // 3. Bambu fab-pack completion publishes handoff-ready metadata for OwO Print / Mux / Terminal.
    let bambu_res = service.invoke_tool(
        "owo_maker_fab_pack_bambu",
        &json!({
            "preset": "gate1_coupon_plate",
            "target_name": "enclosure",
            "revision": "rev1",
            "output_dir": "out/bambu",
            "blender_inputs": [{ "name": "enclosure", "path": "out/enclosure.step" }]
        }),
    );
    assert!(!bambu_res.is_error, "fab_pack_bambu failed: {bambu_res:?}");
    let handoff_state = wait_for_state_publish(
        &mut stream,
        Duration::from_secs(3),
        "bambu print_handoff",
        |sp| {
            sp.summary_state == Some(SummaryState::Happy)
                && sp
                    .payload
                    .get("print_handoff")
                    .and_then(|h| h.get("ready"))
                    .and_then(Value::as_bool)
                    == Some(true)
        },
    )?;
    let handoff = handoff_state
        .payload
        .get("print_handoff")
        .ok_or_else(|| "missing print_handoff".to_owned())?;
    assert!(
        handoff
            .get("output_3mf")
            .and_then(Value::as_str)
            .is_some_and(|p| p.ends_with(".3mf")),
        "expected .3mf path in print_handoff: {handoff}"
    );
    assert_eq!(
        handoff.get("profile").and_then(Value::as_str),
        Some("gate1_coupon_plate")
    );

    // 4. DFM check records run and failed DFM check publishes alert.
    let empty_dfm_dir = root.join("ws").join("empty_dfm_dir");
    fs::create_dir_all(&empty_dfm_dir).map_err(|e| format!("mkdir empty_dfm_dir: {e}"))?;
    let dfm_res = service.invoke_tool(
        "owo_maker_dfm_check",
        &json!({
            "profile": "pcbway",
            "dir": "empty_dfm_dir"
        }),
    );
    assert!(
        dfm_res.is_error || dfm_res.content[0].text.contains("\"passed\":false"),
        "expected failed DFM check, got {dfm_res:?}"
    );
    let alert_dfm =
        wait_for_state_publish(&mut stream, Duration::from_secs(3), "alert dfm", |sp| {
            sp.summary_state == Some(SummaryState::Alert)
                && sp
                    .payload
                    .get("latest_run")
                    .and_then(|r| r.get("wire_tool"))
                    .and_then(Value::as_str)
                    == Some("owo_maker_dfm_check")
        })?;
    assert_eq!(
        alert_dfm
            .payload
            .get("latest_run")
            .and_then(|r| r.get("status"))
            .and_then(Value::as_str),
        Some("error")
    );

    // 5. Sleeping transition on idle shutdown.
    state.mark_sleeping();
    let sleeping = wait_for_state_publish(&mut stream, Duration::from_secs(3), "sleeping", |sp| {
        sp.summary_state == Some(SummaryState::Sleeping)
    })?;
    assert_eq!(
        sleeping
            .payload
            .get("summary_state")
            .and_then(Value::as_str),
        Some("sleeping")
    );

    handle.shutdown_and_join();
    Ok(())
}

#[test]
fn brokered_config_sync_hydrates_updates_echo_suppresses_and_rejects_invalid_fail_closed()
-> TestResult {
    let staging = new_staged_dir("t26-cfg")?;
    let root = staging.path();
    let owod_sock = root.join("owod.sock");
    let listener = CtlUnixListener::bind_with_policy(&owod_sock, PeerAuthPolicy::default())
        .map_err(|e| format!("bind owod.sock: {e}"))?;

    let service = build_service(root, "allow", ScriptedBackend::new())?;

    let mut cfg = CtlDaemonConfig::new(owod_sock, None, Some(root.join("local-approvals")));
    cfg.peer_auth_policy = PeerAuthPolicy::default();
    cfg.state_debounce = Duration::from_millis(10);

    let handle = spawn_ctl_daemon(Arc::clone(&service), cfg);
    let state = handle.state();
    let (session, _reg) = accept_hello_and_register(&listener)?;
    let mut stream = session.into_inner();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| e.to_string())?;

    // Expect event.subscribe(["config.maker.changed"]) and initial config.get("maker.toml").
    let mut saw_subscribe = false;
    let mut initial_cfg_req_id = None;
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline && (!saw_subscribe || initial_cfg_req_id.is_none()) {
        match read_frame(&mut stream, owo_ctl::MAX_FRAME_BYTES) {
            Ok(Envelope::Req { id, method, params }) if method == "event.subscribe" => {
                let topics = params
                    .get("topics")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                assert!(
                    topics
                        .iter()
                        .any(|t| t.as_str() == Some("config.maker.changed")),
                    "expected config.maker.changed subscription, got {topics:?}"
                );
                saw_subscribe = true;
                let mut res = Map::new();
                res.insert("subscribed".to_owned(), json!(["config.maker.changed"]));
                write_frame(
                    &mut stream,
                    &Envelope::ResOk { id, result: res },
                    owo_ctl::MAX_FRAME_BYTES,
                )
                .map_err(|e| e.to_string())?;
            }
            Ok(Envelope::Req { id, method, params }) if method == "config.get" => {
                assert_eq!(
                    params.get("file").and_then(Value::as_str),
                    Some("maker.toml")
                );
                initial_cfg_req_id = Some(id);
            }
            Ok(_) => {}
            Err(e) => return Err(format!("reading initial frames: {e}")),
        }
    }
    assert!(saw_subscribe, "did not receive event.subscribe");
    let req_id =
        initial_cfg_req_id.ok_or_else(|| "did not receive initial config.get".to_owned())?;

    // Reply with valid brokered config (dfm.enabled = false so we can distinguish it from local disk).
    let hash_v1 = "1".repeat(64);
    let cfg_v1 = ConfigGetResult {
        file: "maker.toml".to_owned(),
        generation: 1,
        blake3: hash_v1.clone(),
        config: serde_json::from_value(json!({
            "schema_version": 1,
            "local_only": true,
            "dfm": { "enabled": false, "allow_cloud_upload": false }
        }))
        .map_err(|e| e.to_string())?,
    };
    let result_map = serde_json::to_value(&cfg_v1)
        .map_err(|e| e.to_string())?
        .as_object()
        .cloned()
        .ok_or_else(|| "expected object".to_owned())?;
    write_frame(
        &mut stream,
        &Envelope::ResOk {
            id: req_id,
            result: result_map,
        },
        owo_ctl::MAX_FRAME_BYTES,
    )
    .map_err(|e| e.to_string())?;

    // Wait for hydration.
    let wait_start = Instant::now();
    while !service.has_brokered_config() && wait_start.elapsed() < Duration::from_secs(2) {
        thread::sleep(Duration::from_millis(10));
    }
    assert!(
        service.has_brokered_config(),
        "brokered config not hydrated"
    );

    // handle_config_get reflects hydrated brokered config (dfm.enabled = false).
    let cfg_get_res = service.invoke_tool("owo_maker_config_get", &json!({}));
    assert!(!cfg_get_res.is_error);
    let cfg_json: Value = serde_json::from_str(&cfg_get_res.content[0].text)
        .map_err(|e| format!("parse config_get: {e}"))?;
    assert_eq!(
        cfg_json
            .get("config")
            .and_then(|c| c.get("dfm"))
            .and_then(|d| d.get("enabled"))
            .and_then(Value::as_bool),
        Some(false)
    );

    // Duplicate config.maker.changed with same hash_v1 is echo-suppressed (no config.get sent).
    let mut dup_ev = Map::new();
    dup_ev.insert("topic".to_owned(), json!("config.maker.changed"));
    dup_ev.insert("source_service".to_owned(), json!("control"));
    dup_ev.insert(
        "payload".to_owned(),
        json!({
            "file": "maker.toml",
            "generation": 1,
            "blake3": hash_v1,
            "changed_keys": ["dfm.enabled"]
        }),
    );
    write_frame(
        &mut stream,
        &Envelope::Notify {
            method: "event.emit".to_owned(),
            seq: None,
            ts_ms: None,
            params: dup_ev,
        },
        owo_ctl::MAX_FRAME_BYTES,
    )
    .map_err(|e| e.to_string())?;

    // Send a new config.maker.changed with hash_v2 -> invalid ADR-0014 payload (local_only = false).
    let hash_v2 = "2".repeat(64);
    let mut bad_ev = Map::new();
    bad_ev.insert("topic".to_owned(), json!("config.maker.changed"));
    bad_ev.insert("source_service".to_owned(), json!("control"));
    bad_ev.insert(
        "payload".to_owned(),
        json!({
            "file": "maker.toml",
            "generation": 2,
            "blake3": hash_v2,
            "changed_keys": ["local_only"]
        }),
    );
    write_frame(
        &mut stream,
        &Envelope::Notify {
            method: "event.emit".to_owned(),
            seq: None,
            ts_ms: None,
            params: bad_ev,
        },
        owo_ctl::MAX_FRAME_BYTES,
    )
    .map_err(|e| e.to_string())?;

    // Read the triggered config.get request and reply with invalid local_only = false.
    let mut v2_req_id = None;
    let d2 = Instant::now() + Duration::from_secs(3);
    while Instant::now() < d2 && v2_req_id.is_none() {
        if let Ok(Envelope::Req { id, method, .. }) =
            read_frame(&mut stream, owo_ctl::MAX_FRAME_BYTES)
            && method == "config.get"
        {
            v2_req_id = Some(id);
        }
    }
    let v2_id =
        v2_req_id.ok_or_else(|| "expected config.get after config.maker.changed".to_owned())?;
    let bad_cfg = ConfigGetResult {
        file: "maker.toml".to_owned(),
        generation: 2,
        blake3: hash_v2,
        config: serde_json::from_value(json!({
            "schema_version": 1,
            "local_only": false,
            "dfm": { "enabled": true, "allow_cloud_upload": true }
        }))
        .map_err(|e| e.to_string())?,
    };
    let bad_map = serde_json::to_value(&bad_cfg)
        .map_err(|e| e.to_string())?
        .as_object()
        .cloned()
        .ok_or_else(|| "expected object".to_owned())?;
    write_frame(
        &mut stream,
        &Envelope::ResOk {
            id: v2_id,
            result: bad_map,
        },
        owo_ctl::MAX_FRAME_BYTES,
    )
    .map_err(|e| e.to_string())?;

    // Must reject fail-closed, publish Alert state, and preserve LKG (dfm.enabled = false).
    let alert = wait_for_state_publish(
        &mut stream,
        Duration::from_secs(3),
        "alert bad config",
        |sp| {
            sp.summary_state == Some(SummaryState::Alert)
                && sp
                    .payload
                    .get("config_sync")
                    .and_then(|c| c.get("valid"))
                    .and_then(Value::as_bool)
                    == Some(false)
        },
    )?;
    assert_eq!(
        alert.payload.get("summary_state").and_then(Value::as_str),
        Some("alert")
    );
    let lkg_res = service.invoke_tool("owo_maker_config_get", &json!({}));
    let lkg_json: Value = serde_json::from_str(&lkg_res.content[0].text)
        .map_err(|e| format!("parse lkg config_get: {e}"))?;
    assert_eq!(
        lkg_json
            .get("config")
            .and_then(|c| c.get("local_only"))
            .and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        lkg_json
            .get("config")
            .and_then(|c| c.get("dfm"))
            .and_then(|d| d.get("enabled"))
            .and_then(Value::as_bool),
        Some(false)
    );

    // Reverting back to LKG hash_v1 while in Alert state must NOT be echo-suppressed;
    // it must fetch config.get and clear Alert (summary_state = idle, config_sync.valid = true).
    let mut revert_params = Map::new();
    revert_params.insert("topic".to_owned(), json!("config.maker.changed"));
    revert_params.insert("source_service".to_owned(), json!("control"));
    revert_params.insert(
        "payload".to_owned(),
        json!({
            "file": "maker.toml",
            "generation": 3,
            "blake3": hash_v1,
            "changed_keys": ["local_only"]
        }),
    );
    write_frame(
        &mut stream,
        &Envelope::Notify {
            method: "event.emit".to_owned(),
            seq: None,
            ts_ms: None,
            params: revert_params,
        },
        owo_ctl::MAX_FRAME_BYTES,
    )
    .map_err(|e| e.to_string())?;
    let mut v3_req_id = None;
    let deadline3 = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline3 && v3_req_id.is_none() {
        if let Ok(Envelope::Req { id, method, .. }) =
            read_frame(&mut stream, owo_ctl::MAX_FRAME_BYTES)
            && method == "config.get"
        {
            v3_req_id = Some(id);
        }
    }
    let v3_id = v3_req_id.ok_or_else(|| {
        "expected config.get when reverting invalid config back to LKG".to_owned()
    })?;
    let recovered_cfg = ConfigGetResult {
        file: "maker.toml".to_owned(),
        generation: 3,
        blake3: hash_v1.clone(),
        config: serde_json::from_value(json!({
            "schema_version": 1,
            "local_only": true,
            "dfm": { "enabled": false, "allow_cloud_upload": false }
        }))
        .map_err(|e| e.to_string())?,
    };
    let recovered_map = serde_json::to_value(&recovered_cfg)
        .map_err(|e| e.to_string())?
        .as_object()
        .cloned()
        .ok_or_else(|| "expected object".to_owned())?;
    write_frame(
        &mut stream,
        &Envelope::ResOk {
            id: v3_id,
            result: recovered_map,
        },
        owo_ctl::MAX_FRAME_BYTES,
    )
    .map_err(|e| e.to_string())?;
    let cleared = wait_for_state_publish(
        &mut stream,
        Duration::from_secs(3),
        "alert cleared on LKG revert",
        |sp| {
            sp.summary_state == Some(SummaryState::Idle)
                && sp
                    .payload
                    .get("config_sync")
                    .and_then(|c| c.get("valid"))
                    .and_then(Value::as_bool)
                    == Some(true)
        },
    )?;
    assert_eq!(
        cleared.payload.get("summary_state").and_then(Value::as_str),
        Some("idle")
    );

    // Pre-recording a new hash in local CtlDaemonState (simulating kqueue watcher firing first)
    // must NOT suppress brokered config.maker.changed refresh while brokered sync is active.
    let hash_v4 = "4".repeat(64);
    assert!(state.check_and_record_hash("maker.toml", &hash_v4));
    let mut v4_params = Map::new();
    v4_params.insert("topic".to_owned(), json!("config.maker.changed"));
    v4_params.insert("source_service".to_owned(), json!("control"));
    v4_params.insert(
        "payload".to_owned(),
        json!({
            "file": "maker.toml",
            "generation": 4,
            "blake3": hash_v4,
            "changed_keys": ["dfm.enabled"]
        }),
    );
    write_frame(
        &mut stream,
        &Envelope::Notify {
            method: "event.emit".to_owned(),
            seq: None,
            ts_ms: None,
            params: v4_params,
        },
        owo_ctl::MAX_FRAME_BYTES,
    )
    .map_err(|e| e.to_string())?;
    let mut v4_req_id = None;
    let deadline4 = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline4 && v4_req_id.is_none() {
        if let Ok(Envelope::Req { id, method, .. }) =
            read_frame(&mut stream, owo_ctl::MAX_FRAME_BYTES)
            && method == "config.get"
        {
            v4_req_id = Some(id);
        }
    }
    let v4_id = v4_req_id.ok_or_else(|| {
        "expected config.get even when local watcher already recorded hash".to_owned()
    })?;
    let v4_cfg = ConfigGetResult {
        file: "maker.toml".to_owned(),
        generation: 4,
        blake3: hash_v4,
        config: serde_json::from_value(json!({
            "schema_version": 1,
            "local_only": true,
            "dfm": { "enabled": true, "allow_cloud_upload": false }
        }))
        .map_err(|e| e.to_string())?,
    };
    let v4_map = serde_json::to_value(&v4_cfg)
        .map_err(|e| e.to_string())?
        .as_object()
        .cloned()
        .ok_or_else(|| "expected object".to_owned())?;
    write_frame(
        &mut stream,
        &Envelope::ResOk {
            id: v4_id,
            result: v4_map,
        },
        owo_ctl::MAX_FRAME_BYTES,
    )
    .map_err(|e| e.to_string())?;
    let wait_v4 = Instant::now();
    while wait_v4.elapsed() < Duration::from_secs(2) {
        let cur = service.invoke_tool("owo_maker_config_get", &json!({}));
        if let Ok(val) = serde_json::from_str::<Value>(&cur.content[0].text)
            && val
                .get("config")
                .and_then(|c| c.get("dfm"))
                .and_then(|d| d.get("enabled"))
                .and_then(Value::as_bool)
                == Some(true)
        {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    let v4_res = service.invoke_tool("owo_maker_config_get", &json!({}));
    let v4_json: Value = serde_json::from_str(&v4_res.content[0].text)
        .map_err(|e| format!("parse v4 config_get: {e}"))?;
    assert_eq!(
        v4_json
            .get("config")
            .and_then(|c| c.get("dfm"))
            .and_then(|d| d.get("enabled"))
            .and_then(Value::as_bool),
        Some(true)
    );

    // Disconnect owod -> Pillar 1 standalone fallback restores local disk maker.toml (dfm.enabled = true).
    drop(stream);
    drop(listener);
    handle.shutdown_and_join();
    assert!(!service.has_brokered_config());

    let local_res = service.invoke_tool("owo_maker_config_get", &json!({}));
    assert!(!local_res.is_error);
    let local_json: Value = serde_json::from_str(&local_res.content[0].text)
        .map_err(|e| format!("parse local fallback config_get: {e}"))?;
    assert_eq!(
        local_json
            .get("config")
            .and_then(|c| c.get("dfm"))
            .and_then(|d| d.get("enabled"))
            .and_then(Value::as_bool),
        Some(true)
    );
    let _ = state.config_reload_count();
    Ok(())
}

#[test]
fn unified_owod_approval_store_and_local_fallback_preserve_pillar5_invariants() -> TestResult {
    let staging = new_staged_dir("t26-apr")?;
    let root = staging.path();

    // 1. Standalone Pillar 1 mode (owod absent) uses local ApprovalStore.
    let service = build_service(root, "prompt-user", ScriptedBackend::new())?;
    assert_eq!(service.active_approval_backend_name(), "local");

    let local_stage = service.invoke_tool(
        "owo_maker_mcad_build",
        &json!({ "target": "pad", "output_dir": "out" }),
    );
    assert!(!local_stage.is_error);
    let local_val: Value =
        serde_json::from_str(&local_stage.content[0].text).map_err(|e| e.to_string())?;
    assert_eq!(
        local_val.get("status").and_then(Value::as_str),
        Some("pending_approval")
    );
    let local_id = local_val
        .get("approval_id")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing local approval_id".to_owned())?
        .to_owned();
    assert!(
        root.join("local-approvals")
            .join(format!("{local_id}.json"))
            .exists()
    );

    // Single-use approve succeeds once, replay fails closed.
    let approved = service
        .resolve_approval(&local_id, ApprovalDecision::Approve)
        .map_err(|e| format!("local approve: {e}"))?;
    assert_eq!(
        approved.get("status").and_then(Value::as_str),
        Some("approved_and_applied")
    );
    assert!(
        service
            .resolve_approval(&local_id, ApprovalDecision::Approve)
            .is_err(),
        "replay must fail closed"
    );

    // 2. Unified owod approval backend (coexists with foreign cards, single-use, TTL expiry).
    let unified_dir = root.join("owod-runtime").join("approvals");
    fs::create_dir_all(&unified_dir).map_err(|e| e.to_string())?;
    fs::set_permissions(&unified_dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| e.to_string())?;
    // Drop a non-maker owod card in the same directory to verify coexistence.
    write_private_file(
        &unified_dir.join("apr_11111111111111111111111111111111.json"),
        &json!({
            "id": "apr_11111111111111111111111111111111",
            "command": "print.start",
            "args_hash": "a".repeat(64),
            "caller_audit_hash": "b".repeat(64),
            "high_risk": true,
            "created_at_unix_secs": 1_700_000_000u64,
            "expires_at_unix_secs": 1_700_000_600u64,
            "status": "pending"
        })
        .to_string(),
    )?;

    let owod_backend = Arc::new(OwodApprovalBackend::new(unified_dir.clone()));
    service.set_unified_approval_backend(Some(owod_backend));
    assert_eq!(service.active_approval_backend_name(), "owod");

    // Staging via MakerService writes into unified owod approvals dir with apr_ prefix.
    let unified_stage = service.invoke_tool(
        "owo_maker_ecad_check_drc",
        &json!({ "pcb_path": "board.kicad_pcb", "save_board": true }),
    );
    assert!(!unified_stage.is_error);
    let unified_val: Value =
        serde_json::from_str(&unified_stage.content[0].text).map_err(|e| e.to_string())?;
    let unified_id = unified_val
        .get("approval_id")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing unified approval_id".to_owned())?
        .to_owned();
    assert!(
        unified_id.starts_with("apr_"),
        "expected apr_ prefix in unified store, got {unified_id}"
    );
    assert!(unified_dir.join(format!("{unified_id}.json")).exists());

    // Listing returns only maker's card (ignores foreign print.start card).
    let list_res = service.invoke_tool("owo_maker_approvals_list", &json!({}));
    let list_val: Value =
        serde_json::from_str(&list_res.content[0].text).map_err(|e| e.to_string())?;
    assert_eq!(
        list_val.get("pending_count").and_then(Value::as_u64),
        Some(1)
    );

    // Deny succeeds once, replay fails closed.
    let denied = service
        .resolve_approval(&unified_id, ApprovalDecision::Deny)
        .map_err(|e| format!("unified deny: {e}"))?;
    assert_eq!(denied.get("status").and_then(Value::as_str), Some("denied"));
    assert!(
        service
            .resolve_approval(&unified_id, ApprovalDecision::Approve)
            .is_err(),
        "replay after deny must fail closed"
    );

    // TTL expiry fails closed on unified backend.
    let expired_backend = OwodApprovalBackend::with_ttl(unified_dir, 0);
    let expired_card = expired_backend
        .stage(
            "owo_maker_config_propose",
            "expired test",
            vec!["maker.toml".to_owned()],
            "schema_version = 1",
            ApprovalAction::OverwriteMakerConfig {
                config_path: root.join("cfg").join("maker.toml").display().to_string(),
                proposed_toml: "schema_version = 1\nlocal_only = true\n".to_owned(),
            },
        )
        .map_err(|e| format!("stage expired: {e}"))?;
    let fetched = expired_backend
        .get(&expired_card.approval_id)
        .map_err(|e| format!("get expired: {e}"))?
        .ok_or_else(|| "expected expired card".to_owned())?;
    assert_eq!(fetched.status, ApprovalStatus::Expired);
    assert!(
        expired_backend
            .resolve(&expired_card.approval_id, ApprovalDecision::Approve)
            .is_err(),
        "expired unified card must fail closed"
    );

    // Clearing unified backend falls back to local ApprovalStore.
    service.set_unified_approval_backend(None);
    assert_eq!(service.active_approval_backend_name(), "local");
    let _ = (
        ApprovalStore::new(root.join("local-approvals")),
        CtlDaemonState::new(),
        ErrorObject::new(ErrorCode::InternalError, "unused"),
        AtomicBool::new(false).load(Ordering::Relaxed),
        run_ctl_reconnect_loop_ref::<ScriptedBackend>,
    );
    Ok(())
}

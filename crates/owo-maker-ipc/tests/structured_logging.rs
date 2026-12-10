//! Integration, security, and fuzz tests for Ticket #53 (`[LOG-03]`):
//! 1. Structured JSONL emission to `maker.jsonl` (`0700` dir, `0600` file, `O_NOFOLLOW`) covering
//!    MCAD, ECAD, Blender, DFM pipeline, and Micro-Approval Card events.
//! 2. Strict `ADR-0002` redaction across all log levels (`error` through `trace`).
//! 3. Live `[logging]` reload via `owod` (`state.watch` / `state.delta` `("control", "logging")`
//!    and `event.emit` `logging.changed`) with precedence `OWO_LOG > logging.services.maker >
//!    logging.level > info`.
//! 4. Standalone `kqueue` (`EVFILT_VNODE`) `owo.toml` hot-reload fallback when `owod` is absent,
//!    including fail-closed retention of last-known-good level on malformed TOML.
//! 5. Adversarial/fuzz inputs and symlink rejection without crashing `MakerService`.

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use owo_cad_fs::{StagedTempDir, resolve_staging_root};
use owo_cad_mcp::{CadToolBackend, ServerConfig, ToolDomainError};
use owo_ctl::{
    BackoffConfig, CtlServerSession, CtlUnixListener, Envelope, HelloSnapshot, LogContext,
    LogLevel, LoggerConfig, OwoLogger, PeerAuthPolicy, REDACTED, ServerConfig as CtlServerConfig,
    StateDeltaParams, StateEntry, StateWatchResult, ThemePreset, read_frame, write_frame,
};
use owo_maker_ipc::{
    ApprovalDecision, CtlDaemonConfig, CtlDaemonState, MakerService, MakerServiceConfig,
    create_maker_logger, emit_maker_log, parse_logging_settings_from_json,
    parse_logging_settings_from_toml, run_ctl_reconnect_loop_ref, run_local_config_watcher,
};
use serde_json::{Map, Value, json};

type TestResult = Result<(), String>;

struct StubBackend;

impl CadToolBackend for StubBackend {
    fn call_tool(
        &self,
        tool_name: &str,
        _arguments: &Value,
        _config: &ServerConfig,
    ) -> Result<Value, ToolDomainError> {
        Ok(json!({ "ok": true, "tool": tool_name }))
    }
}

fn new_temp_dir(prefix: &str) -> Result<StagedTempDir, String> {
    let cwd = std::env::current_dir().map_err(|e| e.to_string())?;
    let root = resolve_staging_root(&cwd).map_err(|e| e.to_string())?;
    StagedTempDir::create(&root, prefix).map_err(|e| e.to_string())
}

fn write_allow_policy(path: &Path) -> TestResult {
    fs::write(
        path,
        "schema_version = 1\n\n[services.maker]\nmode = \"allow\"\nallow_unapproved_writes = false\n",
    )
    .map_err(|e| e.to_string())?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())
}

fn write_prompt_policy(path: &Path) -> TestResult {
    fs::write(
        path,
        "schema_version = 1\n\n[services.maker]\nmode = \"prompt-user\"\nallow_unapproved_writes = false\n",
    )
    .map_err(|e| e.to_string())?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())
}

fn parse_jsonl_records(path: &Path) -> Result<Vec<Value>, String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let mut records = Vec::new();
    for (idx, line) in raw.lines().enumerate() {
        let parsed: Value = serde_json::from_str(line)
            .map_err(|e| format!("line {idx} invalid JSON: {e} ({line})"))?;
        records.push(parsed);
    }
    Ok(records)
}

fn accept_hello_and_register(
    listener: &CtlUnixListener,
) -> Result<std::os::unix::net::UnixStream, String> {
    let (stream, peer) = listener.accept_verified().map_err(|e| e.to_string())?;
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| e.to_string())?;
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| e.to_string())?;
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
        .map_err(|e| e.to_string())?;
    let reg_env = session.recv_envelope().map_err(|e| e.to_string())?;
    let reg_id = match reg_env {
        Envelope::Req { id, method, .. } if method == "register" => id,
        other => return Err(format!("expected register request, got {other:?}")),
    };
    let mut reg_res = Map::new();
    reg_res.insert("service_id".to_owned(), json!("maker"));
    reg_res.insert("registered".to_owned(), json!(true));
    let mut stream = session.into_inner();
    write_frame(
        &mut stream,
        &Envelope::ResOk {
            id: reg_id,
            result: reg_res,
        },
        owo_ctl::MAX_FRAME_BYTES,
    )
    .map_err(|e| e.to_string())?;
    Ok(stream)
}

#[test]
fn maker_jsonl_emission_permissions_and_pipeline_events() -> TestResult {
    let tmp = new_temp_dir("log-pipeline")?;
    let workspace = tmp.path().join("ws");
    fs::create_dir_all(&workspace).map_err(|e| e.to_string())?;
    let dfm_dir = workspace.join("fab");
    fs::create_dir_all(&dfm_dir).map_err(|e| e.to_string())?;
    let policy_path = tmp.path().join("mcp-policy.toml");
    write_prompt_policy(&policy_path)?;
    let maker_cfg = tmp.path().join("maker.toml");
    let approvals_dir = tmp.path().join("approvals");
    let log_dir = tmp.path().join("logs");

    let logger = Arc::new(
        OwoLogger::new(LoggerConfig {
            service: "maker".into(),
            level: LogLevel::Debug,
            log_dir: Some(log_dir.clone()),
            max_file_bytes: 1024 * 1024,
            max_rotated_files: 3,
            env_override: None,
        })
        .map_err(|e| e.to_string())?,
    );

    let cfg = MakerServiceConfig::new(
        workspace.clone(),
        policy_path.clone(),
        maker_cfg,
        approvals_dir,
    );
    let service = MakerService::new(StubBackend, cfg).with_logger(Arc::clone(&logger));

    // Read-only MCAD, ECAD, Blender, and DFM pipeline calls.
    let r_mcad = service.invoke_tool(
        "owo_maker_mcad_inspect",
        &json!({ "step_path": "part.step" }),
    );
    assert!(!r_mcad.is_error, "mcad_inspect failed: {r_mcad:?}");
    let r_ecad = service.invoke_tool(
        "owo_maker_ecad_inspect",
        &json!({ "pcb_path": "board.kicad_pcb" }),
    );
    assert!(!r_ecad.is_error, "ecad_inspect failed: {r_ecad:?}");
    let r_blend = service.invoke_tool(
        "owo_maker_blender_verify",
        &json!({ "inputs": [{ "name": "part", "path": "part.step" }] }),
    );
    assert!(!r_blend.is_error, "blender_verify failed: {r_blend:?}");
    let r_dfm = service.invoke_tool(
        "owo_maker_dfm_check",
        &json!({ "profile": "generic", "dir": "fab" }),
    );
    assert!(!r_dfm.is_error, "dfm_check failed: {r_dfm:?}");

    // Stage and resolve a Micro-Approval Card (approval events).
    let propose_res = service.invoke_tool(
        "owo_maker_config_propose",
        &json!({
            "toml": "schema_version = 1\nlocal_only = true\n",
            "reason": "test approval logging"
        }),
    );
    assert!(
        !propose_res.is_error,
        "config_propose failed: {propose_res:?}"
    );
    let propose_json: Value =
        serde_json::from_str(&propose_res.content[0].text).map_err(|e| e.to_string())?;
    let approval_id = propose_json["approval_id"]
        .as_str()
        .ok_or_else(|| "missing approval_id".to_owned())?;
    let _ = service
        .resolve_approval(approval_id, ApprovalDecision::Deny)
        .map_err(|e| e.to_string())?;

    // Verify 0700 dir and 0600 maker.jsonl permissions.
    let dir_mode = fs::metadata(&log_dir)
        .map_err(|e| e.to_string())?
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(dir_mode, 0o700, "expected 0700 log dir");
    let log_path = log_dir.join("maker.jsonl");
    let file_mode = fs::metadata(&log_path)
        .map_err(|e| e.to_string())?
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(file_mode, 0o600, "expected 0600 maker.jsonl");

    let records = parse_jsonl_records(&log_path)?;
    assert!(!records.is_empty(), "expected JSONL records in maker.jsonl");
    for rec in &records {
        assert_eq!(rec["service"], "maker");
        assert!(rec["ts"].as_str().is_some_and(|s| s.ends_with('Z')));
        assert!(rec["fields"].is_object());
    }

    let has_category = |cat: &str| {
        records
            .iter()
            .any(|r| r["fields"]["category"].as_str() == Some(cat))
    };
    assert!(has_category("mcad"), "expected mcad log record");
    assert!(has_category("ecad"), "expected ecad log record");
    assert!(has_category("render"), "expected blender/render log record");
    assert!(has_category("dfm"), "expected dfm log record");
    assert!(
        records
            .iter()
            .any(|r| r["event"].as_str() == Some("approval.staged")),
        "expected approval.staged record"
    );
    assert!(
        records
            .iter()
            .any(|r| r["event"].as_str() == Some("approval.resolved")),
        "expected approval.resolved record"
    );

    Ok(())
}

#[test]
fn strict_adr0002_redaction_across_all_log_levels() -> TestResult {
    let tmp = new_temp_dir("log-redact")?;
    let log_dir = tmp.path().join("logs");
    let logger = OwoLogger::new(LoggerConfig {
        service: "maker".into(),
        level: LogLevel::Trace,
        log_dir: Some(log_dir.clone()),
        max_file_bytes: 1024 * 1024,
        max_rotated_files: 2,
        env_override: None,
    })
    .map_err(|e| e.to_string())?;

    let fake_gh = ["ghp", "_secretTokenValue1234567890"].concat();
    let fake_ant = ["sk-ant", "-api03-sensitiveValue999"].concat();
    let fake_bearer = ["Bearer ", "eyJhbGciOiJIUzI1NiJ9.secret"].concat();
    let fake_pem = ["-----BEGIN ", "PRIVATE KEY-----\nabc"].concat();

    for level in [
        LogLevel::Error,
        LogLevel::Warn,
        LogLevel::Info,
        LogLevel::Debug,
        LogLevel::Trace,
    ] {
        let mut fields = Map::new();
        fields.insert("safe_key".into(), Value::String("ok_metadata".into()));
        fields.insert("api_key".into(), Value::String("plain_secret_key".into()));
        fields.insert("token".into(), Value::String("x_owo_secret_tok".into()));
        fields.insert("authorization".into(), Value::String(fake_bearer.clone()));
        fields.insert("clipboard".into(), Value::String("copied_user_text".into()));
        fields.insert(
            "transcript".into(),
            Value::String("spoken_user_words".into()),
        );
        fields.insert("raw_text".into(), Value::String("typed_password".into()));
        fields.insert("note_gh".into(), Value::String(fake_gh.clone()));
        fields.insert("note_ant".into(), Value::String(fake_ant.clone()));
        fields.insert("note_pem".into(), Value::String(fake_pem.clone()));

        emit_maker_log(
            Some(&logger),
            level,
            "maker::security",
            "security.redaction_probe",
            LogContext::default(),
            fields,
        );
    }

    let raw = fs::read_to_string(log_dir.join("maker.jsonl")).map_err(|e| e.to_string())?;
    for forbidden in [
        "plain_secret_key",
        "x_owo_secret_tok",
        "copied_user_text",
        "spoken_user_words",
        "typed_password",
        &fake_gh,
        &fake_ant,
        &fake_bearer,
        &fake_pem,
    ] {
        assert!(
            !raw.contains(forbidden),
            "ADR-0002 violation: raw secret leaked into maker.jsonl: {forbidden}"
        );
    }

    let records = parse_jsonl_records(&log_dir.join("maker.jsonl"))?;
    assert_eq!(
        records.len(),
        5,
        "expected one record per level (error..trace)"
    );
    for rec in &records {
        assert_eq!(rec["fields"]["safe_key"], "ok_metadata");
        for key in [
            "api_key",
            "token",
            "authorization",
            "clipboard",
            "transcript",
            "raw_text",
            "note_gh",
            "note_ant",
            "note_pem",
        ] {
            assert_eq!(
                rec["fields"][key].as_str(),
                Some(REDACTED),
                "expected {key} redacted at level {}",
                rec["level"]
            );
        }
    }
    Ok(())
}

#[test]
fn live_owod_reload_via_statetable_and_logging_changed_and_precedence() -> TestResult {
    let tmp = new_temp_dir("log-owod")?;
    let workspace = tmp.path().join("ws");
    fs::create_dir_all(&workspace).map_err(|e| e.to_string())?;
    let policy_path = tmp.path().join("mcp-policy.toml");
    write_allow_policy(&policy_path)?;
    let maker_cfg = tmp.path().join("maker.toml");
    let approvals_dir = tmp.path().join("approvals");
    let log_dir = tmp.path().join("logs");
    let sock_dir = tmp.path().join("run");
    let owod_sock = sock_dir.join("owod.sock");

    let logger = Arc::new(
        OwoLogger::new(LoggerConfig {
            service: "maker".into(),
            level: LogLevel::Info,
            log_dir: Some(log_dir.clone()),
            max_file_bytes: 1024 * 1024,
            max_rotated_files: 2,
            env_override: None,
        })
        .map_err(|e| e.to_string())?,
    );

    let listener = CtlUnixListener::bind(&owod_sock).map_err(|e| e.to_string())?;
    let cfg = MakerServiceConfig::new(workspace, policy_path, maker_cfg, approvals_dir);
    let service = Arc::new(MakerService::new(StubBackend, cfg).with_logger(Arc::clone(&logger)));
    let state = Arc::new(CtlDaemonState::new().with_logger(Arc::clone(&logger)));

    let mut ctl_cfg = CtlDaemonConfig::new(owod_sock.clone(), None, None);
    ctl_cfg.backoff = BackoffConfig {
        initial_ms: 20,
        max_ms: 100,
        jitter_pct: 0,
    };
    ctl_cfg.peer_auth_policy = PeerAuthPolicy::default();

    let svc_bg = Arc::clone(&service);
    let state_bg = Arc::clone(&state);
    let daemon_thread = thread::spawn(move || {
        run_ctl_reconnect_loop_ref(svc_bg.as_ref(), ctl_cfg, state_bg);
    });

    let mut stream = accept_hello_and_register(&listener)?;
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| e.to_string())?;

    // Expect event.subscribe (including logging.changed) and state.watch for (control, logging).
    let mut saw_subscribe = false;
    let mut saw_state_watch = false;
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline && (!saw_subscribe || !saw_state_watch) {
        match read_frame(&mut stream, owo_ctl::MAX_FRAME_BYTES) {
            Ok(Envelope::Req { id, method, params }) if method == "event.subscribe" => {
                let topics = params
                    .get("topics")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                assert!(
                    topics.iter().any(|t| t.as_str() == Some("logging.changed")),
                    "expected logging.changed in event.subscribe, got {topics:?}"
                );
                saw_subscribe = true;
                let mut res = Map::new();
                res.insert(
                    "subscribed".to_owned(),
                    json!(["config.maker.changed", "logging.changed"]),
                );
                write_frame(
                    &mut stream,
                    &Envelope::ResOk { id, result: res },
                    owo_ctl::MAX_FRAME_BYTES,
                )
                .map_err(|e| e.to_string())?;
            }
            Ok(Envelope::Req { id, method, params }) if method == "state.watch" => {
                assert_eq!(
                    params.get("service_id").and_then(Value::as_str),
                    Some("control")
                );
                assert_eq!(params.get("key").and_then(Value::as_str), Some("logging"));
                saw_state_watch = true;
                let mut payload = Map::new();
                payload.insert("level".into(), json!("warn"));
                payload.insert("services".into(), json!({}));
                let watch_res = StateWatchResult {
                    subscribed: true,
                    snapshot: vec![StateEntry {
                        service_id: "control".into(),
                        key: "logging".into(),
                        summary_state: None,
                        payload,
                        updated_at_unix_ms: 1,
                    }],
                };
                let res_map = match serde_json::to_value(&watch_res).map_err(|e| e.to_string())? {
                    Value::Object(m) => m,
                    _ => return Err("expected object".into()),
                };
                write_frame(
                    &mut stream,
                    &Envelope::ResOk {
                        id,
                        result: res_map,
                    },
                    owo_ctl::MAX_FRAME_BYTES,
                )
                .map_err(|e| e.to_string())?;
            }
            Ok(_) => {}
            Err(e) => return Err(format!("reading initial frames: {e}")),
        }
    }
    assert!(saw_subscribe, "missing event.subscribe");
    assert!(
        saw_state_watch,
        "missing state.watch for (control, logging)"
    );

    // Wait for initial StateTable snapshot to apply level = warn.
    let wait_level = |expected: LogLevel| -> TestResult {
        let dl = Instant::now() + Duration::from_secs(3);
        while Instant::now() < dl {
            if logger.level() == expected {
                return Ok(());
            }
            thread::sleep(Duration::from_millis(10));
        }
        Err(format!(
            "timed out waiting for level {expected:?}, still {:?}",
            logger.level()
        ))
    };
    wait_level(LogLevel::Warn)?;

    // Send state.delta raising logging.services.maker to debug (overrides global warn).
    let mut delta_payload = Map::new();
    delta_payload.insert("level".into(), json!("warn"));
    delta_payload.insert("services".into(), json!({ "maker": "debug" }));
    let delta = StateDeltaParams {
        service_id: "control".into(),
        key: "logging".into(),
        removed: false,
        summary_state: None,
        payload: Some(delta_payload),
        updated_at_unix_ms: 2,
    };
    let delta_map = match serde_json::to_value(&delta).map_err(|e| e.to_string())? {
        Value::Object(m) => m,
        _ => return Err("expected object".into()),
    };
    write_frame(
        &mut stream,
        &Envelope::Notify {
            method: "state.delta".into(),
            params: delta_map,
            seq: None,
            ts_ms: Some(2),
        },
        owo_ctl::MAX_FRAME_BYTES,
    )
    .map_err(|e| e.to_string())?;
    wait_level(LogLevel::Debug)?;

    // Send event.emit logging.changed setting global trace + services.maker = error.
    let mut ev_params = Map::new();
    ev_params.insert("topic".into(), json!("logging.changed"));
    ev_params.insert("source_service".into(), json!("control"));
    ev_params.insert(
        "payload".into(),
        json!({
            "level": "trace",
            "services": { "maker": "error" },
            "file": "owo.toml",
            "generation": 2,
            "blake3": "a".repeat(64)
        }),
    );
    write_frame(
        &mut stream,
        &Envelope::Notify {
            method: "event.emit".into(),
            params: ev_params,
            seq: None,
            ts_ms: Some(3),
        },
        owo_ctl::MAX_FRAME_BYTES,
    )
    .map_err(|e| e.to_string())?;
    wait_level(LogLevel::Error)?;

    // Malformed logging.changed carrying a valid blake3 must NOT poison the owo.toml hash cache.
    let bad_ev_hash = "b".repeat(64);
    let mut bad_ev = Map::new();
    bad_ev.insert("topic".into(), json!("logging.changed"));
    bad_ev.insert("source_service".into(), json!("control"));
    bad_ev.insert(
        "payload".into(),
        json!({
            "level": "not_a_level",
            "blake3": bad_ev_hash
        }),
    );
    write_frame(
        &mut stream,
        &Envelope::Notify {
            method: "event.emit".into(),
            params: bad_ev,
            seq: None,
            ts_ms: Some(4),
        },
        owo_ctl::MAX_FRAME_BYTES,
    )
    .map_err(|e| e.to_string())?;

    // Send a valid logging.changed with the exact same blake3 -> must still apply!
    let mut valid_same_hash = Map::new();
    valid_same_hash.insert("topic".into(), json!("logging.changed"));
    valid_same_hash.insert("source_service".into(), json!("control"));
    valid_same_hash.insert(
        "payload".into(),
        json!({
            "level": "warn",
            "services": {},
            "blake3": bad_ev_hash
        }),
    );
    write_frame(
        &mut stream,
        &Envelope::Notify {
            method: "event.emit".into(),
            params: valid_same_hash,
            seq: None,
            ts_ms: Some(5),
        },
        owo_ctl::MAX_FRAME_BYTES,
    )
    .map_err(|e| e.to_string())?;
    wait_level(LogLevel::Warn)?;

    // Dotted config.changed key ("logging.services.maker") must trigger owo.toml reload.
    let owo_toml_sibling = tmp.path().join("owo.toml");
    fs::write(
        &owo_toml_sibling,
        "schema_version = 1\n\n[logging]\nlevel = \"info\"\n\n[logging.services]\nmaker = \"trace\"\n",
    )
    .map_err(|e| e.to_string())?;
    fs::set_permissions(&owo_toml_sibling, fs::Permissions::from_mode(0o600))
        .map_err(|e| e.to_string())?;
    let mut dotted_cfg = Map::new();
    dotted_cfg.insert("file".into(), json!("owo.toml"));
    dotted_cfg.insert("generation".into(), json!(3));
    dotted_cfg.insert("blake3".into(), json!("c".repeat(64)));
    dotted_cfg.insert("changed_keys".into(), json!(["logging.services.maker"]));
    write_frame(
        &mut stream,
        &Envelope::Notify {
            method: "config.changed".into(),
            params: dotted_cfg,
            seq: None,
            ts_ms: Some(6),
        },
        owo_ctl::MAX_FRAME_BYTES,
    )
    .map_err(|e| e.to_string())?;
    wait_level(LogLevel::Trace)?;

    state.request_shutdown();
    drop(stream);
    daemon_thread
        .join()
        .map_err(|_| "daemon thread panicked".to_owned())?;

    // Verify OWO_LOG env_override beats logging.services.maker and logging.level.
    let env_logger = create_maker_logger(None, Some(log_dir.clone()), Some(LogLevel::Trace))
        .map_err(|e| e.to_string())?;
    env_logger.set_level(LogLevel::Error);
    assert_eq!(env_logger.level(), LogLevel::Error);
    assert_eq!(env_logger.effective_level(), LogLevel::Trace);

    Ok(())
}

#[test]
fn standalone_kqueue_owo_toml_live_reload_without_owod() -> TestResult {
    let tmp = new_temp_dir("log-kqueue")?;
    let cfg_dir = tmp.path().join("owo-cfg");
    fs::create_dir_all(&cfg_dir).map_err(|e| e.to_string())?;
    let maker_cfg = cfg_dir.join("maker.toml");
    let owo_toml = cfg_dir.join("owo.toml");
    let log_dir = tmp.path().join("logs");

    fs::write(
        &owo_toml,
        "schema_version = 1\n\n[logging]\nlevel = \"warn\"\n",
    )
    .map_err(|e| e.to_string())?;
    fs::set_permissions(&owo_toml, fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())?;

    let logger = Arc::new(
        create_maker_logger(Some(&owo_toml), Some(log_dir.clone()), None)
            .map_err(|e| e.to_string())?,
    );
    assert_eq!(logger.level(), LogLevel::Warn);

    let state = Arc::new(CtlDaemonState::new().with_logger(Arc::clone(&logger)));
    let state_bg = Arc::clone(&state);
    let watcher_thread = thread::spawn(move || {
        run_local_config_watcher(maker_cfg, state_bg);
    });

    // Give kqueue DirWatcher a brief moment to arm on cfg_dir.
    thread::sleep(Duration::from_millis(80));

    // Atomic rename (matching `owo config set`) triggers kqueue EVFILT_VNODE immediately.
    let owo_tmp = cfg_dir.join("owo.toml.tmp");
    fs::write(
        &owo_tmp,
        "schema_version = 1\n\n[logging]\nlevel = \"error\"\n\n[logging.services]\nmaker = \"debug\"\n",
    )
    .map_err(|e| e.to_string())?;
    fs::set_permissions(&owo_tmp, fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())?;
    fs::rename(&owo_tmp, &owo_toml).map_err(|e| e.to_string())?;

    let dl = Instant::now() + Duration::from_secs(4);
    while Instant::now() < dl && logger.level() != LogLevel::Debug {
        thread::sleep(Duration::from_millis(25));
    }
    assert_eq!(
        logger.level(),
        LogLevel::Debug,
        "standalone kqueue watcher did not reload owo.toml [logging]"
    );

    // In-place overwrite (non-atomic editor save) is also picked up on the 1 s idle wake.
    fs::write(
        &owo_toml,
        "schema_version = 1\n\n[logging]\nlevel = \"trace\"\n",
    )
    .map_err(|e| e.to_string())?;
    let dl2 = Instant::now() + Duration::from_secs(3);
    while Instant::now() < dl2 && logger.level() != LogLevel::Trace {
        thread::sleep(Duration::from_millis(25));
    }
    assert_eq!(
        logger.level(),
        LogLevel::Trace,
        "standalone watcher did not pick up in-place owo.toml overwrite"
    );

    // Malformed owo.toml via atomic rename triggers kqueue immediately, must fail closed and
    // retain LKG Trace level, and must not block a subsequent valid reload.
    fs::write(&owo_tmp, "[logging]\nlevel = \"not_a_real_level\"\n").map_err(|e| e.to_string())?;
    fs::set_permissions(&owo_tmp, fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())?;
    fs::rename(&owo_tmp, &owo_toml).map_err(|e| e.to_string())?;
    thread::sleep(Duration::from_millis(200));
    assert_eq!(logger.level(), LogLevel::Trace);

    fs::write(
        &owo_tmp,
        "schema_version = 1\n\n[logging]\nlevel = \"warn\"\n",
    )
    .map_err(|e| e.to_string())?;
    fs::set_permissions(&owo_tmp, fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())?;
    fs::rename(&owo_tmp, &owo_toml).map_err(|e| e.to_string())?;
    let dl3 = Instant::now() + Duration::from_secs(3);
    while Instant::now() < dl3 && logger.level() != LogLevel::Warn {
        thread::sleep(Duration::from_millis(25));
    }
    assert_eq!(logger.level(), LogLevel::Warn);

    state.request_shutdown();
    watcher_thread
        .join()
        .map_err(|_| "watcher thread panicked".to_owned())?;
    Ok(())
}

#[test]
fn rejects_symlink_log_file_and_keeps_service_running() -> TestResult {
    let tmp = new_temp_dir("log-symlink")?;
    let workspace = tmp.path().join("ws");
    fs::create_dir_all(&workspace).map_err(|e| e.to_string())?;
    let policy_path = tmp.path().join("mcp-policy.toml");
    write_allow_policy(&policy_path)?;
    let maker_cfg = tmp.path().join("maker.toml");
    let approvals_dir = tmp.path().join("approvals");
    let log_dir = tmp.path().join("logs");
    fs::create_dir_all(&log_dir).map_err(|e| e.to_string())?;
    fs::set_permissions(&log_dir, fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;

    let victim = tmp.path().join("victim.txt");
    fs::write(&victim, "untouched").map_err(|e| e.to_string())?;
    symlink(&victim, log_dir.join("maker.jsonl")).map_err(|e| e.to_string())?;

    let logger = Arc::new(
        OwoLogger::new(LoggerConfig {
            service: "maker".into(),
            level: LogLevel::Debug,
            log_dir: Some(log_dir),
            max_file_bytes: 1024 * 1024,
            max_rotated_files: 2,
            env_override: None,
        })
        .map_err(|e| e.to_string())?,
    );
    let cfg = MakerServiceConfig::new(workspace, policy_path, maker_cfg, approvals_dir);
    let service = MakerService::new(StubBackend, cfg).with_logger(logger);

    let res = service.invoke_tool(
        "owo_maker_mcad_inspect",
        &json!({ "step_path": "part.step" }),
    );
    assert!(
        !res.is_error,
        "service must stay alive when log sink rejects symlink"
    );
    assert_eq!(
        fs::read_to_string(&victim).map_err(|e| e.to_string())?,
        "untouched",
        "O_NOFOLLOW must prevent writing through symlink"
    );
    Ok(())
}

#[test]
fn fuzz_malformed_logging_toml_and_json_never_panics() {
    let valid_toml_cases = ["", "schema_version = 1", "[logging]"];
    for raw in valid_toml_cases {
        assert!(
            parse_logging_settings_from_toml(raw).is_ok(),
            "expected valid default TOML: {raw:?}"
        );
    }

    let invalid_toml_cases = [
        "[logging]\nlevel = \"verbose\"",
        "[logging]\nlevel = 123",
        "[logging]\nmax_file_mb = -5",
        "[logging]\nmax_file_mb = 999999999999999",
        "[logging]\nmax_rotated_files = 0",
        "[logging.services]\nmaker = \"invalid\"",
        "[logging.services]\nmaker = 42",
        "not valid toml {{{",
        "[logging]\nservices = \"not_a_table\"",
    ];
    for raw in invalid_toml_cases {
        assert!(
            parse_logging_settings_from_toml(raw).is_err(),
            "expected fail-closed Err for malformed TOML: {raw:?}"
        );
    }

    let invalid_json_cases = [
        json!({}),
        json!({ "level": "invalid" }),
        json!({ "level": 123 }),
        json!({ "level": "debug", "services": "bad" }),
        json!({ "level": "debug", "services": { "maker": "bogus" } }),
        json!({ "level": "debug", "services": { "maker": null } }),
    ];
    for val in invalid_json_cases {
        if let Value::Object(map) = val {
            assert!(
                parse_logging_settings_from_json(&map).is_none(),
                "expected fail-closed None for malformed JSON: {map:?}"
            );
        }
    }
}

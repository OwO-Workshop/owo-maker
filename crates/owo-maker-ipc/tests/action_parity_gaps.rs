//! 4-tier verification suite (`RULE-030`) for Ticket #41:
//! closes all 7 `owo-maker` agent-user action-parity gaps across `owod` (`owo-ctl/v1`)
//! and `control.sock` fallback.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use owo_cad_fs::{StagedTempDir, resolve_staging_root};
use owo_cad_mcp::{
    CadToolBackend, DispatchOutcome, LocalCadBackend, ServerConfig, ToolDomainError,
    dispatch_tool_call,
};
use owo_ctl::{
    BackoffConfig, CtlServerSession, CtlUnixListener, Envelope, HelloSnapshot, PeerAuthPolicy,
    RiskTier, ServerConfig as CtlServerConfig, ThemePreset, read_frame, write_frame,
};
use owo_maker_ipc::{
    ControlSocketListener, CtlDaemonConfig, FreecadStatus, MAKER_COMMAND_MAPPINGS, MakerService,
    MakerServiceConfig, RpcClient, all_service_tool_defs, build_maker_ability_manifest,
    command_to_wire_tool, serve_rpc_connection_with_shutdown, spawn_ctl_daemon,
    wire_to_command_name,
};
use serde_json::{Map, Value, json};

type TestResult = Result<(), String>;

const WRITE_TOOLS_SEVEN: [&str; 7] = [
    "owo_maker_mcad_build",
    "owo_maker_ecad_route",
    "owo_maker_ecad_check_drc",
    "owo_maker_ecad_export",
    "owo_maker_blender_render",
    "owo_maker_fab_pack_pcbway",
    "owo_maker_fab_pack_bambu",
];

const NEW_PARITY_TOOLS: [(&str, &str); 3] = [
    ("maker.mcad_step_to_glb", "owo_maker_mcad_step_to_glb"),
    ("maker.ecad_jobset", "owo_maker_ecad_jobset"),
    (
        "maker.freecad_techdraw_export",
        "owo_maker_freecad_techdraw_export",
    ),
];

struct EchoBackend;

impl CadToolBackend for EchoBackend {
    fn call_tool(
        &self,
        tool_name: &str,
        arguments: &Value,
        _config: &ServerConfig,
    ) -> Result<Value, ToolDomainError> {
        Ok(json!({
            "ok": true,
            "tool": tool_name,
            "args": arguments,
        }))
    }
}

fn new_staged_dir(prefix: &str) -> Result<StagedTempDir, String> {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let root = resolve_staging_root(manifest_dir).map_err(|e| e.to_string())?;
    StagedTempDir::create(&root, prefix).map_err(|e| e.to_string())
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
    mode: &str,
    allow_unapproved_writes: bool,
    backend: B,
) -> Result<Arc<MakerService<B>>, String> {
    let ws = root.join("ws");
    fs::create_dir_all(&ws).map_err(|e| format!("mkdir ws: {e}"))?;
    let cfg_dir = root.join("cfg");
    let policy_path = cfg_dir.join("mcp-policy.toml");
    write_private_file(
        &policy_path,
        &format!(
            "schema_version = 1\ndefault_action = \"off\"\n\n[services.maker]\nmode = \"{mode}\"\nallow_cloud_upload = false\nallow_unapproved_writes = {allow_unapproved_writes}\n"
        ),
    )?;
    let maker_cfg = cfg_dir.join("maker.toml");
    write_private_file(
        &maker_cfg,
        "schema_version = 1\nlocal_only = true\n\n[dfm]\nenabled = true\nallow_cloud_upload = false\n",
    )?;
    let approvals_dir = root.join("approvals");
    let svc_cfg = MakerServiceConfig::new(ws, policy_path, maker_cfg, approvals_dir);
    let svc = MakerService::new(backend, svc_cfg)
        .with_freecad_probe(|| FreecadStatus::absent("test-absent"));
    Ok(Arc::new(svc))
}

fn accept_owod_stream(
    listener: &CtlUnixListener,
) -> Result<(std::os::unix::net::UnixStream, Map<String, Value>), String> {
    let (stream, peer) = listener
        .accept_verified()
        .map_err(|e| format!("accept_verified: {e}"))?;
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
    Ok((session.into_inner(), reg_params))
}

fn invoke_over_owod(
    stream: &mut std::os::unix::net::UnixStream,
    id: u64,
    command: &str,
    arguments: Value,
) -> Result<Map<String, Value>, String> {
    let mut params = Map::new();
    params.insert("command".to_owned(), Value::String(command.to_owned()));
    params.insert("arguments".to_owned(), arguments);
    write_frame(
        stream,
        &Envelope::Req {
            id,
            method: "command.invoke".to_owned(),
            params,
        },
        owo_ctl::MAX_FRAME_BYTES,
    )
    .map_err(|e| format!("write invoke {command}: {e}"))?;

    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        let frame =
            read_frame(stream, owo_ctl::MAX_FRAME_BYTES).map_err(|e| format!("read frame: {e}"))?;
        match frame {
            Envelope::ResOk {
                id: resp_id,
                result,
            } if resp_id == id => return Ok(result),
            Envelope::ResErr { id: resp_id, error } if resp_id == id => {
                return Err(format!("owod error {:?}: {}", error.code, error.message));
            }
            _ => continue,
        }
    }
    Err(format!("timed out waiting for owod response id={id}"))
}

// ============================================================================
// Tier 1 (Unit): AbilityManifest + ServiceToolDef metadata for all 25 tools
// ============================================================================

#[test]
fn tier1_unit_all_25_tools_have_non_destructive_metadata_and_correct_risk_tiers() -> TestResult {
    let manifest = build_maker_ability_manifest();
    manifest
        .validate()
        .map_err(|e| format!("AbilityManifest failed validation: {e}"))?;
    assert_eq!(manifest.commands.len(), 25);
    assert_eq!(MAKER_COMMAND_MAPPINGS.len(), 25);

    // GAP-1: config_propose must NOT be RiskTier::Privileged.
    let config_propose_spec = manifest
        .commands
        .iter()
        .find(|c| c.name == "maker.config_propose")
        .ok_or("missing maker.config_propose in AbilityManifest")?;
    assert_eq!(config_propose_spec.risk_tier, RiskTier::Write);
    assert!(!config_propose_spec.requires_approval);

    // GAP-3: ecad_check_drc must be RiskTier::ReadOnly so read-only DRC passes owod.
    let drc_spec = manifest
        .commands
        .iter()
        .find(|c| c.name == "maker.ecad_check_drc")
        .ok_or("missing maker.ecad_check_drc in AbilityManifest")?;
    assert_eq!(drc_spec.risk_tier, RiskTier::ReadOnly);

    // Zero Privileged commands in AbilityManifest.
    for cmd in &manifest.commands {
        assert_ne!(
            cmd.risk_tier,
            RiskTier::Privileged,
            "command {} must not be RiskTier::Privileged",
            cmd.name
        );
        assert_eq!(
            cmd.input_schema.get("$schema").and_then(Value::as_str),
            Some("https://json-schema.org/draft/2020-12/schema"),
            "command {} missing Draft 2020-12 input $schema",
            cmd.name
        );
        assert_eq!(
            cmd.output_schema.get("$schema").and_then(Value::as_str),
            Some("https://json-schema.org/draft/2020-12/schema"),
            "command {} missing Draft 2020-12 output $schema",
            cmd.name
        );
    }

    // GAP-1 & GAP-2: zero tools in ServiceToolDef advertise destructive: true, and all declare Draft 2020-12 $schema.
    let defs_rw = all_service_tool_defs(false);
    assert_eq!(defs_rw.len(), 25);
    for def in &defs_rw {
        assert!(
            !def.destructive,
            "ServiceToolDef '{}' must have destructive = false",
            def.name
        );
        assert_eq!(
            def.input_schema.get("$schema").and_then(Value::as_str),
            Some("https://json-schema.org/draft/2020-12/schema"),
            "ServiceToolDef '{}' missing Draft 2020-12 $schema",
            def.name
        );
    }

    // GAP-4, GAP-5, GAP-6: all 3 new tools exist in both catalogs as Write, non-destructive.
    for &(cmd, wire) in &NEW_PARITY_TOOLS {
        assert_eq!(command_to_wire_tool(cmd), Some(wire));
        assert_eq!(wire_to_command_name(wire), Some(cmd));
        let spec = manifest
            .commands
            .iter()
            .find(|c| c.name == cmd)
            .ok_or_else(|| format!("missing {cmd} in AbilityManifest"))?;
        assert_eq!(spec.risk_tier, RiskTier::Write);
        let def = defs_rw
            .iter()
            .find(|d| d.name == wire)
            .ok_or_else(|| format!("missing {wire} in ServiceToolDef"))?;
        assert!(!def.read_only);
        assert!(!def.destructive);
    }

    // GAP-7: mcad_build schema accepts script_path + script_args and requires only output_dir.
    let mcad_build_def = defs_rw
        .iter()
        .find(|d| d.name == "owo_maker_mcad_build")
        .ok_or("missing owo_maker_mcad_build")?;
    let required = mcad_build_def.input_schema["required"]
        .as_array()
        .ok_or("mcad_build missing required array")?;
    assert_eq!(required, &vec![json!("output_dir")]);
    assert!(
        mcad_build_def.input_schema["properties"]
            .get("script_path")
            .is_some()
    );
    assert!(
        mcad_build_def.input_schema["properties"]
            .get("script_args")
            .is_some()
    );

    Ok(())
}

// ============================================================================
// Tier 2 (Integration) + Tier 3 (Sim): owod vs control.sock fallback parity
// ============================================================================

#[test]
fn tier2_and_tier3_integration_and_sim_owod_vs_control_sock_parity() -> TestResult {
    let temp = new_staged_dir("t41-parity-sim-")?;
    let service_allow = build_service(temp.path(), "allow", true, EchoBackend)?;

    // 1. Standalone control.sock fallback (no owod running).
    let rpc_dir = temp.path().join("rpc");
    fs::create_dir_all(&rpc_dir).map_err(|e| format!("mkdir rpc: {e}"))?;
    fs::set_permissions(&rpc_dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("chmod rpc: {e}"))?;
    let control_sock = rpc_dir.join("control.sock");
    let rpc_listener = ControlSocketListener::bind_self_bound(&control_sock)
        .map_err(|e| format!("bind control.sock: {e}"))?;
    let stop_rpc = Arc::new(AtomicBool::new(false));
    let stop_rpc_bg = Arc::clone(&stop_rpc);
    let svc_bg = Arc::clone(&service_allow);
    let rpc_thread = thread::spawn(move || {
        while !stop_rpc_bg.load(Ordering::Relaxed) {
            if let Ok((stream, peer)) = rpc_listener.accept_verified() {
                let _ = serve_rpc_connection_with_shutdown(
                    stream,
                    &peer,
                    svc_bg.as_ref(),
                    stop_rpc_bg.as_ref(),
                    None,
                );
            }
        }
    });

    let mut rpc_client = RpcClient::connect(&control_sock, Duration::from_secs(5))
        .map_err(|e| format!("connect control.sock: {e}"))?;
    let described = rpc_client
        .describe()
        .map_err(|e| format!("control.sock describe: {e}"))?;
    assert_eq!(described.tools.len(), 25);
    assert!(
        described.tools.iter().all(|t| !t.destructive),
        "control.sock fallback must advertise destructive=false on all 25 tools"
    );

    // Verify config_propose and all 7 write tools + 3 new tools succeed over control.sock.
    let cfg_res = rpc_client
        .call_tool(
            "owo_maker_config_propose",
            json!({
                "toml": "schema_version = 1\nlocal_only = true\n\n[dfm]\nenabled = true\nallow_cloud_upload = false\n",
                "reason": "parity test"
            }),
        )
        .map_err(|e| format!("control.sock config_propose: {e}"))?;
    assert!(
        !cfg_res.is_error,
        "control.sock config_propose failed: {cfg_res:?}"
    );

    for tool in WRITE_TOOLS_SEVEN {
        assert!(
            described.tools.iter().any(|t| t.name == tool),
            "control.sock missing write tool {tool}"
        );
    }

    let step_glb_res = rpc_client
        .call_tool(
            "owo_maker_mcad_step_to_glb",
            json!({ "step_path": "part.step", "output_glb": "part.glb" }),
        )
        .map_err(|e| format!("control.sock mcad_step_to_glb: {e}"))?;
    assert!(
        !step_glb_res.is_error,
        "mcad_step_to_glb failed: {step_glb_res:?}"
    );

    let jobset_res = rpc_client
        .call_tool(
            "owo_maker_ecad_jobset",
            json!({ "project_path": "b.kicad_pro", "jobset_path": "b.kicad_jobset" }),
        )
        .map_err(|e| format!("control.sock ecad_jobset: {e}"))?;
    assert!(!jobset_res.is_error, "ecad_jobset failed: {jobset_res:?}");

    let freecad_res = rpc_client
        .call_tool(
            "owo_maker_freecad_techdraw_export",
            json!({ "step_path": "part.step", "output_path": "part.pdf" }),
        )
        .map_err(|e| format!("control.sock freecad_techdraw_export: {e}"))?;
    assert!(
        !freecad_res.is_error,
        "freecad_techdraw_export failed: {freecad_res:?}"
    );

    let generic_build_res = rpc_client
        .call_tool(
            "owo_maker_mcad_build",
            json!({ "script_path": "custom.py", "output_dir": "out", "script_args": ["--rev", "1"] }),
        )
        .map_err(|e| format!("control.sock generic mcad_build: {e}"))?;
    assert!(
        !generic_build_res.is_error,
        "generic mcad_build failed: {generic_build_res:?}"
    );

    // 2. Federated owod mode: verify identical 25-tool catalog and invocations.
    let owod_dir = temp.path().join("owod");
    fs::create_dir_all(&owod_dir).map_err(|e| format!("mkdir owod: {e}"))?;
    fs::set_permissions(&owod_dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("chmod owod: {e}"))?;
    let owod_sock = owod_dir.join("owod.sock");
    let owod_listener = CtlUnixListener::bind_with_policy(
        &owod_sock,
        PeerAuthPolicy {
            verify_code_signing: true,
            ..PeerAuthPolicy::default()
        },
    )
    .map_err(|e| format!("bind owod.sock: {e}"))?;
    let mut ctl_cfg = CtlDaemonConfig::new(
        owod_sock.clone(),
        Some(control_sock.clone()),
        Some(service_allow.config().approvals_dir.clone()),
    );
    ctl_cfg.backoff = BackoffConfig {
        initial_ms: 50,
        max_ms: 150,
        jitter_pct: 0,
    };
    let handle = spawn_ctl_daemon(Arc::clone(&service_allow), ctl_cfg);
    let (mut owod_stream, reg_params) = accept_owod_stream(&owod_listener)?;
    let owod_cmds = reg_params["abilities"]["commands"]
        .as_array()
        .ok_or("missing abilities.commands")?;
    assert_eq!(owod_cmds.len(), 25);

    // Sim check: exact 1-to-1 parity between control.sock tool set and owod command set.
    let control_wire_set: BTreeSet<String> =
        described.tools.iter().map(|t| t.name.clone()).collect();
    let owod_wire_set: BTreeSet<String> = owod_cmds
        .iter()
        .filter_map(|c| c.get("name").and_then(Value::as_str))
        .filter_map(command_to_wire_tool)
        .map(str::to_owned)
        .collect();
    assert_eq!(control_wire_set, owod_wire_set);

    // Invoke config_propose and new tools over owod.
    let owod_cfg = invoke_over_owod(
        &mut owod_stream,
        10,
        "maker.config_propose",
        json!({
            "toml": "schema_version = 1\nlocal_only = true\n\n[dfm]\nenabled = true\nallow_cloud_upload = false\n",
            "reason": "owod parity test"
        }),
    )?;
    assert_eq!(
        owod_cfg
            .get("output")
            .and_then(|o| o.get("status"))
            .and_then(Value::as_str),
        Some("applied")
    );

    let owod_glb = invoke_over_owod(
        &mut owod_stream,
        11,
        "maker.mcad_step_to_glb",
        json!({ "step_path": "part.step", "output_glb": "part.glb" }),
    )?;
    assert_eq!(
        owod_glb.get("output").and_then(|o| o.get("ok")),
        Some(&Value::Bool(true))
    );
    assert_eq!(
        owod_glb
            .get("output")
            .and_then(|o| o.get("tool"))
            .and_then(Value::as_str),
        Some("mcad_step_to_glb")
    );

    let owod_jobset = invoke_over_owod(
        &mut owod_stream,
        12,
        "maker.ecad_jobset",
        json!({ "project_path": "b.kicad_pro", "jobset_path": "b.kicad_jobset" }),
    )?;
    assert_eq!(
        owod_jobset
            .get("output")
            .and_then(|o| o.get("tool"))
            .and_then(Value::as_str),
        Some("ecad_jobset")
    );

    let owod_freecad = invoke_over_owod(
        &mut owod_stream,
        13,
        "maker.freecad_techdraw_export",
        json!({ "step_path": "part.step", "output_path": "part.pdf" }),
    )?;
    assert_eq!(
        owod_freecad
            .get("output")
            .and_then(|o| o.get("tool"))
            .and_then(Value::as_str),
        Some("freecad_techdraw_export")
    );

    let owod_generic_build = invoke_over_owod(
        &mut owod_stream,
        14,
        "maker.mcad_build",
        json!({ "script_path": "custom.py", "output_dir": "out", "script_args": ["--rev", "1"] }),
    )?;
    assert_eq!(
        owod_generic_build
            .get("output")
            .and_then(|o| o.get("tool"))
            .and_then(Value::as_str),
        Some("mcad_build")
    );

    handle.shutdown_and_join();
    stop_rpc.store(true, Ordering::Relaxed);
    let _ = rpc_client.ping();
    let _ = rpc_thread.join();
    Ok(())
}

#[test]
fn tier2_ecad_check_drc_read_only_vs_save_board_over_both_owod_and_control_sock() -> TestResult {
    let temp = new_staged_dir("t41-drc-ro-")?;
    let service_ro = build_service(temp.path(), "read-only", false, EchoBackend)?;

    // Direct control.sock in read-only mode.
    let rpc_dir = temp.path().join("rpc");
    fs::create_dir_all(&rpc_dir).map_err(|e| format!("mkdir rpc: {e}"))?;
    fs::set_permissions(&rpc_dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("chmod rpc: {e}"))?;
    let control_sock = rpc_dir.join("control.sock");
    let rpc_listener = ControlSocketListener::bind_self_bound(&control_sock)
        .map_err(|e| format!("bind control.sock: {e}"))?;
    let stop_rpc = Arc::new(AtomicBool::new(false));
    let stop_rpc_bg = Arc::clone(&stop_rpc);
    let svc_bg = Arc::clone(&service_ro);
    let rpc_thread = thread::spawn(move || {
        while !stop_rpc_bg.load(Ordering::Relaxed) {
            if let Ok((stream, peer)) = rpc_listener.accept_verified() {
                let _ = serve_rpc_connection_with_shutdown(
                    stream,
                    &peer,
                    svc_bg.as_ref(),
                    stop_rpc_bg.as_ref(),
                    None,
                );
            }
        }
    });

    let mut rpc_client = RpcClient::connect(&control_sock, Duration::from_secs(5))
        .map_err(|e| format!("connect control.sock: {e}"))?;
    let drc_ro_omitted = rpc_client
        .call_tool(
            "owo_maker_ecad_check_drc",
            json!({ "pcb_path": "board.kicad_pcb" }),
        )
        .map_err(|e| format!("control.sock drc omitted: {e}"))?;
    assert!(
        !drc_ro_omitted.is_error,
        "expected read-only DRC to pass: {drc_ro_omitted:?}"
    );

    let drc_ro_false = rpc_client
        .call_tool(
            "owo_maker_ecad_check_drc",
            json!({ "pcb_path": "board.kicad_pcb", "save_board": false }),
        )
        .map_err(|e| format!("control.sock drc false: {e}"))?;
    assert!(!drc_ro_false.is_error);

    let drc_ro_save = rpc_client
        .call_tool(
            "owo_maker_ecad_check_drc",
            json!({ "pcb_path": "board.kicad_pcb", "save_board": true }),
        )
        .map_err(|e| format!("control.sock drc save_board=true: {e}"))?;
    assert!(drc_ro_save.is_error);
    assert!(drc_ro_save.content[0].text.contains("READ_ONLY_MODE"));

    // Federated owod in read-only mode.
    let owod_dir = temp.path().join("owod");
    fs::create_dir_all(&owod_dir).map_err(|e| format!("mkdir owod: {e}"))?;
    fs::set_permissions(&owod_dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("chmod owod: {e}"))?;
    let owod_sock = owod_dir.join("owod.sock");
    let owod_listener = CtlUnixListener::bind_with_policy(
        &owod_sock,
        PeerAuthPolicy {
            verify_code_signing: true,
            ..PeerAuthPolicy::default()
        },
    )
    .map_err(|e| format!("bind owod.sock: {e}"))?;
    let mut ctl_cfg = CtlDaemonConfig::new(
        owod_sock.clone(),
        Some(control_sock.clone()),
        Some(service_ro.config().approvals_dir.clone()),
    );
    ctl_cfg.backoff = BackoffConfig {
        initial_ms: 50,
        max_ms: 150,
        jitter_pct: 0,
    };
    let handle = spawn_ctl_daemon(Arc::clone(&service_ro), ctl_cfg);
    let (mut owod_stream, _) = accept_owod_stream(&owod_listener)?;

    let owod_ro_ok = invoke_over_owod(
        &mut owod_stream,
        20,
        "maker.ecad_check_drc",
        json!({ "pcb_path": "board.kicad_pcb" }),
    )?;
    assert_eq!(
        owod_ro_ok.get("output").and_then(|o| o.get("ok")),
        Some(&Value::Bool(true))
    );
    assert_eq!(
        owod_ro_ok
            .get("output")
            .and_then(|o| o.get("tool"))
            .and_then(Value::as_str),
        Some("ecad_check_drc")
    );

    let owod_save_blocked = invoke_over_owod(
        &mut owod_stream,
        21,
        "maker.ecad_check_drc",
        json!({ "pcb_path": "board.kicad_pcb", "save_board": true }),
    );
    match owod_save_blocked {
        Err(msg) => assert!(
            msg.contains("READ_ONLY_MODE") || msg.contains("read-only"),
            "expected READ_ONLY_MODE error over owod, got: {msg}"
        ),
        Ok(res) => {
            return Err(format!(
                "expected owod to block save_board=true, got {res:?}"
            ));
        }
    }

    handle.shutdown_and_join();
    stop_rpc.store(true, Ordering::Relaxed);
    let _ = rpc_client.ping();
    let _ = rpc_thread.join();
    Ok(())
}

// ============================================================================
// Tier 4 (Agent Fuzzing): Adversarial inputs across all 4 newly exposed surfaces
// ============================================================================

#[test]
fn tier4_fuzz_new_surfaces_reject_traversal_symlinks_tmp_and_bad_schemas_without_panics()
-> TestResult {
    let temp = new_staged_dir("t41-fuzz-")?;
    let ws = temp.path().join("ws");
    fs::create_dir_all(&ws).map_err(|e| e.to_string())?;
    let outside = temp.path().join("outside.py");
    fs::write(&outside, "print('escape')\n").map_err(|e| e.to_string())?;
    let real_step = ws.join("real.step");
    fs::write(&real_step, "ISO-10303-21;\nEND-ISO-10303-21;\n").map_err(|e| e.to_string())?;
    let real_py = ws.join("ok.py");
    fs::write(&real_py, "pass\n").map_err(|e| e.to_string())?;
    let link_py = ws.join("link.py");
    symlink(&real_py, &link_py).map_err(|e| e.to_string())?;
    let link_step = ws.join("link.step");
    symlink(&real_step, &link_step).map_err(|e| e.to_string())?;
    let real_jobset = ws.join("b.kicad_jobset");
    fs::write(&real_jobset, "{}").map_err(|e| e.to_string())?;
    let real_pro = ws.join("b.kicad_pro");
    fs::write(&real_pro, "{}").map_err(|e| e.to_string())?;
    let link_jobset = ws.join("link.kicad_jobset");
    symlink(&real_jobset, &link_jobset).map_err(|e| e.to_string())?;
    let outside_dir = temp.path().join("outside_dir");
    fs::create_dir_all(&outside_dir).map_err(|e| e.to_string())?;
    let symlink_dir = ws.join("symlink_dir");
    symlink(&outside_dir, &symlink_dir).map_err(|e| e.to_string())?;

    let backend = LocalCadBackend;
    let cfg = ServerConfig::new(ws.clone(), false);

    // 1. Fuzz mcad_build generic script_path (including ancestor symlink & --output-dir override).
    let mcad_cases = [
        json!({ "output_dir": "out" }),
        json!({ "target": "terminal", "script_path": "ok.py", "output_dir": "out" }),
        json!({ "script_path": "../outside.py", "output_dir": "out" }),
        json!({ "script_path": outside.display().to_string(), "output_dir": "out" }),
        json!({ "script_path": "link.py", "output_dir": "out" }),
        json!({ "script_path": "ok.py", "output_dir": "symlink_dir/sub" }),
        json!({ "script_path": "real.step", "output_dir": "out" }),
        json!({ "script_path": "ok.py", "output_dir": "/tmp/evil" }),
        json!({ "script_path": "ok.py", "output_dir": "out", "script_args": ["bad\0arg"] }),
        json!({ "script_path": "ok.py", "output_dir": "out", "script_args": ["--output-dir", "/tmp/evil"] }),
        json!({ "script_path": "ok.py", "output_dir": "out", "script_args": ["--output-dir=/tmp/evil"] }),
        json!({ "script_path": "ok.py", "output_dir": "out", "extra": 1 }),
    ];
    for case in mcad_cases {
        let outcome = dispatch_tool_call(&backend, &cfg, "mcad_build", &case);
        assert!(
            matches!(
                outcome,
                DispatchOutcome::DomainError(_) | DispatchOutcome::InvalidParams(_)
            ),
            "expected structured error for mcad_build case {case}, got {outcome:?}"
        );
    }

    // 2. Fuzz ecad_jobset.
    let jobset_cases = [
        json!({}),
        json!({ "project_path": "../evil.kicad_pro", "jobset_path": "b.kicad_jobset" }),
        json!({ "project_path": "b.kicad_pro", "jobset_path": "link.kicad_jobset" }),
        json!({ "project_path": "b.kicad_pro", "jobset_path": "ok.py" }),
        json!({ "project_path": "/tmp/a.kicad_pro", "jobset_path": "b.kicad_jobset" }),
        json!({ "project_path": "b.kicad_pro", "jobset_path": "b.kicad_jobset", "output_name": "--inject" }),
        json!({ "project_path": "b.kicad_pro", "jobset_path": "b.kicad_jobset", "unknown": true }),
    ];
    for case in jobset_cases {
        let outcome = dispatch_tool_call(&backend, &cfg, "ecad_jobset", &case);
        assert!(
            matches!(
                outcome,
                DispatchOutcome::DomainError(_) | DispatchOutcome::InvalidParams(_)
            ),
            "expected structured error for ecad_jobset case {case}, got {outcome:?}"
        );
    }

    // 3. Fuzz mcad_step_to_glb.
    let glb_cases = [
        json!({ "step_path": "../escape.step", "output_glb": "out.glb" }),
        json!({ "step_path": "link.step", "output_glb": "out.glb" }),
        json!({ "step_path": "real.step", "output_glb": "/tmp/out.glb" }),
        json!({ "step_path": "real.step", "output_glb": "out.glb", "linear_deflection_mm": 0.0 }),
        json!({ "step_path": "real.step", "output_glb": "out.glb", "angular_deflection_rad": -1.0 }),
        json!({ "step_path": "real.step" }),
    ];
    for case in glb_cases {
        let outcome = dispatch_tool_call(&backend, &cfg, "mcad_step_to_glb", &case);
        assert!(
            matches!(
                outcome,
                DispatchOutcome::DomainError(_) | DispatchOutcome::InvalidParams(_)
            ),
            "expected structured error for mcad_step_to_glb case {case}, got {outcome:?}"
        );
    }

    // 4. Fuzz freecad_techdraw_export (including ancestor symlink, mismatched ext, and FREECAD_UNAVAILABLE).
    let freecad_cases = [
        json!({ "step_path": "../escape.step", "output_path": "out.pdf" }),
        json!({ "step_path": "link.step", "output_path": "out.pdf" }),
        json!({ "step_path": "real.step", "output_path": "symlink_dir/out.pdf" }),
        json!({ "step_path": "ok.py", "output_path": "out.pdf" }),
        json!({ "step_path": "real.step", "output_path": "real.step" }),
        json!({ "step_path": "real.step", "output_path": "out.step", "format": "pdf" }),
        json!({ "step_path": "real.step", "output_path": "/private/tmp/out.pdf" }),
        json!({ "step_path": "real.step", "output_path": "out.pdf", "scale": 0.0 }),
        json!({ "step_path": "real.step", "output_path": "out.pdf", "format": "exe" }),
        json!({ "step_path": "real.step", "output_path": "out.pdf", "title": "bad\ntitle" }),
        json!({ "step_path": "real.step", "output_path": "out.pdf", "projection": "three_view" }),
    ];
    for case in freecad_cases {
        let outcome = dispatch_tool_call(&backend, &cfg, "freecad_techdraw_export", &case);
        assert!(
            matches!(
                outcome,
                DispatchOutcome::DomainError(_) | DispatchOutcome::InvalidParams(_)
            ),
            "expected structured error for freecad_techdraw_export case {case}, got {outcome:?}"
        );
    }

    // 5. Pillar 5 pre-approval schema rejection + ecad_jobset target_paths under allow_unapproved_writes=false.
    let svc_prompt = build_service(temp.path(), "prompt-user", false, EchoBackend)?;
    let bad_build = svc_prompt.invoke_tool("owo_maker_mcad_build", &json!({ "output_dir": "out" }));
    assert!(bad_build.is_error);
    assert!(bad_build.content[0].text.contains("INVALID_PARAMS"));
    let bad_jobset = svc_prompt.invoke_tool("owo_maker_ecad_jobset", &json!({}));
    assert!(bad_jobset.is_error);
    assert!(bad_jobset.content[0].text.contains("INVALID_PARAMS"));
    assert!(
        svc_prompt
            .approvals()
            .list()
            .map_err(|e| e.to_string())?
            .is_empty(),
        "invalid payloads must not stage Micro-Approval Cards"
    );

    let svc_guarded = build_service(temp.path(), "allow", false, EchoBackend)?;
    let staged_jobset = svc_guarded.invoke_tool(
        "owo_maker_ecad_jobset",
        &json!({ "project_path": "b.kicad_pro", "jobset_path": "b.kicad_jobset" }),
    );
    assert!(!staged_jobset.is_error);
    let staged_val: Value =
        serde_json::from_str(&staged_jobset.content[0].text).map_err(|e| e.to_string())?;
    assert_eq!(staged_val["status"], "pending_approval");
    let targets = staged_val["card"]["target_paths"]
        .as_array()
        .ok_or("missing card.target_paths")?;
    assert!(
        targets.contains(&json!("b.kicad_pro")) && targets.contains(&json!("b.kicad_jobset")),
        "expected jobset target_paths to include project_path and jobset_path, got {targets:?}"
    );

    Ok(())
}

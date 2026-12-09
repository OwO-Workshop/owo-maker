//! Unit and integration tests for Pillar 5 `owo_maker_*` Service RPC v1 over `0600` `AF_UNIX`,
//! peer credential verification, fail-closed `mcp-policy.toml`, and Micro-Approval Card staging.

use std::fs;
use std::io::{BufReader, Cursor};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use owo_cad_fs::{StagedTempDir, resolve_staging_root};
use owo_cad_mcp::{CadToolBackend, ServerConfig, ToolDomainError};
use owo_maker_config::{MakerConfig, load_from_path};
use owo_maker_ipc::{
    ApprovalDecision, ApprovalStatus, ApprovalStore, ConnectionGate, ERROR_CODE_POLICY_DENIED,
    ERROR_CODE_POLICY_OFF, ERROR_CODE_READ_ONLY_MODE, IpcError, MakerService, MakerServiceConfig,
    PolicyTier, RpcClient, SERVICE_NAME, SERVICE_RPC_VERSION, UnixIpcListener, WIRE_PREFIX,
    load_maker_policy, parse_maker_policy_toml, run_maker_mcp_socket_bridge, run_maker_mcp_stdio,
    serve_next, verify_peer, verify_peer_with_expected_uid,
};
use serde_json::{Value, json};

struct MockBackend {
    calls: Mutex<Vec<(String, Value)>>,
}

impl MockBackend {
    fn new() -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
        }
    }
}

impl CadToolBackend for MockBackend {
    fn call_tool(
        &self,
        tool_name: &str,
        arguments: &Value,
        config: &ServerConfig,
    ) -> Result<Value, ToolDomainError> {
        if let Ok(mut g) = self.calls.lock() {
            g.push((tool_name.to_owned(), arguments.clone()));
        }
        Ok(json!({
            "tool": tool_name,
            "read_only": config.read_only,
            "echo": arguments,
        }))
    }
}

fn new_staged_dir(prefix: &str) -> Result<StagedTempDir, String> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .ok_or("missing workspace root")?;
    let staging_root =
        resolve_staging_root(workspace_root).map_err(|e| format!("resolve_staging_root: {e}"))?;
    StagedTempDir::create(&staging_root, prefix).map_err(|e| format!("StagedTempDir: {e}"))
}

fn write_private_policy(dir: &Path, content: &str) -> Result<PathBuf, String> {
    let cfg_dir = dir.join("cfg");
    fs::create_dir_all(&cfg_dir).map_err(|e| format!("create cfg dir: {e}"))?;
    fs::set_permissions(&cfg_dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("chmod cfg dir: {e}"))?;
    let path = cfg_dir.join("mcp-policy.toml");
    fs::write(&path, content).map_err(|e| format!("write policy: {e}"))?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("chmod policy: {e}"))?;
    Ok(path)
}

#[test]
fn peer_verification_checks_euid_and_local_peertoken_and_rejects_mismatch() -> Result<(), String> {
    let (a, _b) = UnixStream::pair().map_err(|e| format!("UnixStream::pair: {e}"))?;

    let creds = verify_peer(a.as_raw_fd()).map_err(|e| format!("verify_peer: {e}"))?;
    assert_eq!(creds.pid, Some(std::process::id() as i32));
    assert_eq!(creds.audit_token[1], creds.uid);

    // Mismatched expected UID MUST fail closed with PeerUidMismatch.
    let mismatch = verify_peer_with_expected_uid(a.as_raw_fd(), creds.uid.wrapping_add(1));
    assert!(
        matches!(mismatch, Err(IpcError::PeerUidMismatch { .. })),
        "expected PeerUidMismatch"
    );

    // Invalid fd MUST fail closed with PeerVerification.
    let invalid = verify_peer(-1);
    assert!(
        matches!(invalid, Err(IpcError::PeerVerification(_))),
        "expected PeerVerification on invalid fd"
    );

    Ok(())
}

#[test]
fn unix_socket_enforces_0700_0600_symlink_refusal_and_service_rpc_v1_roundtrip()
-> Result<(), String> {
    let temp = new_staged_dir("ipc")?;
    let sock_dir = temp.path().join("m");
    let sock_path = sock_dir.join("c.sock");

    // Insecure 0755 parent directory is refused by verify_private_dir, while UnixIpcListener::bind
    // auto-tightens user-owned 0755 directories to 0700 via O_DIRECTORY | O_NOFOLLOW + fchmod.
    let bad_dir = temp.path().join("bad");
    fs::create_dir_all(&bad_dir).map_err(|e| format!("mkdir bad: {e}"))?;
    fs::set_permissions(&bad_dir, fs::Permissions::from_mode(0o755))
        .map_err(|e| format!("chmod bad: {e}"))?;
    assert!(matches!(
        owo_maker_ipc::verify_private_dir(&bad_dir),
        Err(IpcError::InsecurePermissions { .. })
    ));
    let tightened = UnixIpcListener::bind(&bad_dir.join("c.sock"))
        .map_err(|e| format!("UnixIpcListener::bind auto-tighten: {e}"))?;
    assert_eq!(
        fs::symlink_metadata(&bad_dir)
            .map_err(|e| format!("stat tightened dir: {e}"))?
            .mode()
            & 0o7777,
        0o700
    );
    drop(tightened);

    // Symlinked parent directory must be refused fail-closed.
    let real_dir = temp.path().join("real");
    fs::create_dir_all(&real_dir).map_err(|e| format!("mkdir real: {e}"))?;
    fs::set_permissions(&real_dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("chmod real: {e}"))?;
    let sym_dir = temp.path().join("sym");
    symlink(&real_dir, &sym_dir).map_err(|e| format!("symlink: {e}"))?;
    assert!(matches!(
        UnixIpcListener::bind(&sym_dir.join("c.sock")),
        Err(IpcError::SymlinkRefused(_))
    ));

    // Bind legitimate 0700/0600 socket.
    let listener =
        UnixIpcListener::bind(&sock_path).map_err(|e| format!("UnixIpcListener::bind: {e}"))?;
    let dir_mode = fs::symlink_metadata(&sock_dir)
        .map_err(|e| format!("stat dir: {e}"))?
        .mode()
        & 0o7777;
    let sock_mode = fs::symlink_metadata(&sock_path)
        .map_err(|e| format!("stat sock: {e}"))?
        .mode()
        & 0o7777;
    assert_eq!(dir_mode, 0o700);
    assert_eq!(sock_mode, 0o600);

    // Start MakerService with read-only policy.
    let policy_path = write_private_policy(
        temp.path(),
        r#"
schema_version = 1
default_action = "off"

[services.maker]
mode = "read-only"
allow_cloud_upload = false
allow_unapproved_writes = false
"#,
    )?;
    let cfg = MakerServiceConfig::new(
        temp.path().to_path_buf(),
        policy_path,
        temp.path().join("cfg").join("maker.toml"),
        temp.path().join("approvals"),
    );
    let service = Arc::new(MakerService::new(MockBackend::new(), cfg));
    let gate = ConnectionGate::new(4);

    let service_clone = Arc::clone(&service);
    let sock_for_client = sock_path.clone();
    let client_thread = std::thread::spawn(move || -> Result<(), String> {
        let mut client = RpcClient::connect(&sock_for_client, Duration::from_secs(5))
            .map_err(|e| format!("connect: {e}"))?;

        let ping = client.ping().map_err(|e| format!("ping: {e}"))?;
        assert!(ping.ok);
        assert_eq!(ping.service, SERVICE_NAME);

        let health = client.health().map_err(|e| format!("health: {e}"))?;
        assert_eq!(health.service, SERVICE_NAME);
        assert_eq!(health.details["policy_tier"], "read-only");
        assert_eq!(health.details["allow_cloud_upload"], false);
        assert_eq!(health.details["allow_unapproved_writes"], false);

        let desc = client.describe().map_err(|e| format!("describe: {e}"))?;
        assert_eq!(desc.service, SERVICE_NAME);
        assert_eq!(desc.protocol_version, SERVICE_RPC_VERSION);
        assert!(!desc.tools.is_empty());
        assert!(desc.tools.iter().all(|t| t.name.starts_with(WIRE_PREFIX)));
        assert!(desc.tools.iter().any(|t| t.name == "owo_maker_status"));
        assert!(desc.tools.iter().any(|t| t.name == "owo_maker_config_get"));
        assert!(
            !desc.tools.iter().any(|t| t.name == "owo_maker_mcad_build"),
            "write tool must not be listed in read-only mode"
        );

        let status_res = client
            .call_tool("owo_maker_status", json!({}))
            .map_err(|e| format!("call_tool status: {e}"))?;
        assert!(!status_res.is_error);
        assert!(status_res.content[0].text.contains("cad_status"));

        let blocked = client
            .call_tool(
                "owo_maker_mcad_build",
                json!({ "target": "pad", "output_dir": "out" }),
            )
            .map_err(|e| format!("call_tool mcad_build: {e}"))?;
        assert!(blocked.is_error);
        assert!(blocked.content[0].text.contains(ERROR_CODE_READ_ONLY_MODE));

        Ok(())
    });

    let server_handle = serve_next(&listener, &service_clone, &gate, Duration::from_secs(5))
        .map_err(|e| format!("serve_next: {e}"))?
        .ok_or("expected server connection handle")?;

    client_thread
        .join()
        .map_err(|_| "client thread panicked".to_owned())??;
    server_handle
        .join()
        .map_err(|_| "server thread panicked".to_owned())?;

    Ok(())
}

#[test]
fn mcp_policy_fails_closed_on_missing_invalid_insecure_or_invariant_violation() -> Result<(), String>
{
    let temp = new_staged_dir("pol")?;

    // 1. Missing policy file -> Off.
    let missing = load_maker_policy(&temp.path().join("nope/mcp-policy.toml"), None);
    assert_eq!(missing.tier, PolicyTier::Off);
    assert!(missing.fail_closed_reason.is_some());

    // 2. Invalid TOML -> Off.
    let bad_toml = write_private_policy(temp.path(), "not = [valid")?;
    assert_eq!(load_maker_policy(&bad_toml, None).tier, PolicyTier::Off);

    // 3. Hard invariant violations -> fail closed to Err / Off.
    assert!(
        parse_maker_policy_toml(
            r#"
schema_version = 1
default_action = "off"
[services.maker]
mode = "allow"
allow_cloud_upload = true
"#,
            None
        )
        .is_err()
    );
    assert!(
        parse_maker_policy_toml(
            r#"
schema_version = 1
default_action = "off"
[services.maker]
mode = "allow"
allow_unapproved_writes = true
"#,
            None
        )
        .is_err()
    );
    assert!(
        parse_maker_policy_toml(
            r#"
schema_version = 1
default_action = "allow"
fail_closed_on_invalid = false
"#,
            None
        )
        .is_err()
    );
    assert!(
        parse_maker_policy_toml(
            r#"
schema_version = 1
default_action = "allow"
immutable_via_mcp = false
"#,
            None
        )
        .is_err()
    );

    // 4. Valid 0600 policy -> ReadOnly, then chmod 0644 -> immediately fails closed to Off!
    let valid_path = write_private_policy(
        temp.path(),
        r#"
schema_version = 1
default_action = "off"

[services.maker]
mode = "read-only"

[profiles.maker]
description = "Maker persona"
tool_allowlist = ["owo_maker_status", "owo_maker_ecad_inspect"]
tool_denylist = ["owo_maker_ecad_inspect"]
[profiles.maker.services]
maker = "read-only"
"#,
    )?;
    let loaded = load_maker_policy(&valid_path, None);
    assert_eq!(loaded.tier, PolicyTier::ReadOnly);

    // Profile denylist wins over allowlist.
    let prof = load_maker_policy(&valid_path, Some("maker"));
    assert_eq!(prof.tier, PolicyTier::ReadOnly);
    assert!(prof.is_tool_permitted("owo_maker_status"));
    assert!(!prof.is_tool_permitted("owo_maker_ecad_inspect"));
    assert!(!prof.is_tool_permitted("owo_maker_mcad_inspect"));

    // Unknown profile -> fail closed to Off.
    assert_eq!(
        load_maker_policy(&valid_path, Some("nonexistent")).tier,
        PolicyTier::Off
    );

    // Tamper permissions to 0644 -> fail closed to Off.
    fs::set_permissions(&valid_path, fs::Permissions::from_mode(0o644))
        .map_err(|e| format!("chmod 0644: {e}"))?;
    assert_eq!(load_maker_policy(&valid_path, None).tier, PolicyTier::Off);

    // Symlinked policy -> fail closed to Off.
    fs::set_permissions(&valid_path, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("chmod 0600: {e}"))?;
    let sym_policy = temp.path().join("cfg").join("sym-policy.toml");
    symlink(&valid_path, &sym_policy).map_err(|e| format!("symlink policy: {e}"))?;
    assert_eq!(load_maker_policy(&sym_policy, None).tier, PolicyTier::Off);

    Ok(())
}

#[test]
fn approval_staging_guards_config_and_baseline_writes_and_resolves_single_use() -> Result<(), String>
{
    let temp = new_staged_dir("app")?;
    let policy_path = write_private_policy(
        temp.path(),
        r#"
schema_version = 1
default_action = "off"

[services.maker]
mode = "allow"
allow_cloud_upload = false
allow_unapproved_writes = false
"#,
    )?;
    let maker_toml_path = temp.path().join("cfg").join("maker.toml");
    let approvals_dir = temp.path().join("approvals");
    let backend = MockBackend::new();
    let cfg = MakerServiceConfig::new(
        temp.path().to_path_buf(),
        policy_path,
        maker_toml_path.clone(),
        approvals_dir.clone(),
    );
    let service = MakerService::new(backend, cfg);

    // 1. In `allow` mode, fresh staged build output executes directly.
    let fresh_res = service.invoke_tool(
        "owo_maker_mcad_build",
        &json!({ "target": "pad", "output_dir": "fresh-out" }),
    );
    assert!(!fresh_res.is_error);
    let fresh_json: Value =
        serde_json::from_str(&fresh_res.content[0].text).map_err(|e| format!("json: {e}"))?;
    assert_eq!(fresh_json["tool"], "mcad_build");

    // 2. Writing into a directory containing an existing frozen baseline `.step` MUST escalate to Micro-Approval Card!
    let baseline_dir = temp.path().join("baseline-cad");
    fs::create_dir_all(&baseline_dir).map_err(|e| format!("mkdir baseline: {e}"))?;
    fs::write(baseline_dir.join("enclosure.step"), "ISO-10303-21;")
        .map_err(|e| format!("write step: {e}"))?;

    let staged_baseline = service.invoke_tool(
        "owo_maker_mcad_build",
        &json!({ "target": "pad", "output_dir": "baseline-cad" }),
    );
    assert!(!staged_baseline.is_error);
    let staged_json: Value =
        serde_json::from_str(&staged_baseline.content[0].text).map_err(|e| format!("json: {e}"))?;
    assert_eq!(staged_json["status"], "pending_approval");
    let baseline_id = staged_json["approval_id"]
        .as_str()
        .ok_or("missing approval_id")?
        .to_owned();

    // 3. `owo_maker_ecad_check_drc(save_board: true)` MUST ALWAYS stage a Micro-Approval Card!
    let drc_staged = service.invoke_tool(
        "owo_maker_ecad_check_drc",
        &json!({ "pcb_path": "board.kicad_pcb", "save_board": true }),
    );
    assert!(!drc_staged.is_error);
    let drc_json: Value =
        serde_json::from_str(&drc_staged.content[0].text).map_err(|e| format!("json: {e}"))?;
    assert_eq!(drc_json["status"], "pending_approval");

    // 4. `owo_maker_config_propose` MUST ALWAYS stage a Micro-Approval Card and NEVER write maker.toml directly!
    let proposed_toml = MakerConfig::default()
        .to_toml()
        .map_err(|e| format!("to_toml: {e}"))?;
    let cfg_staged = service.invoke_tool(
        "owo_maker_config_propose",
        &json!({ "toml": proposed_toml, "reason": "Enable maker config" }),
    );
    assert!(!cfg_staged.is_error);
    assert!(
        !maker_toml_path.exists(),
        "maker.toml must not be written before approval"
    );
    let cfg_json: Value =
        serde_json::from_str(&cfg_staged.content[0].text).map_err(|e| format!("json: {e}"))?;
    assert_eq!(cfg_json["status"], "pending_approval");
    let cfg_approval_id = cfg_json["approval_id"]
        .as_str()
        .ok_or("missing cfg approval_id")?
        .to_owned();

    // Verify approvals list reports all 3 pending cards.
    let list_res = service.invoke_tool("owo_maker_approvals_list", &json!({}));
    assert!(!list_res.is_error);
    let list_json: Value =
        serde_json::from_str(&list_res.content[0].text).map_err(|e| format!("json: {e}"))?;
    assert_eq!(list_json["pending_count"], 3);

    // Approve config proposal -> atomically writes 0600 maker.toml!
    let approved = service
        .resolve_approval(&cfg_approval_id, ApprovalDecision::Approve)
        .map_err(|e| format!("resolve approve: {e}"))?;
    assert_eq!(approved["status"], "approved_and_applied");
    assert!(maker_toml_path.exists());
    let loaded_cfg =
        load_from_path(&maker_toml_path).map_err(|e| format!("load_from_path: {e}"))?;
    assert!(loaded_cfg.local_only);

    // Single-use enforcement: resolving again MUST fail closed.
    assert!(
        service
            .resolve_approval(&cfg_approval_id, ApprovalDecision::Approve)
            .is_err()
    );

    // Deny baseline overwrite -> transitions to Denied and does not execute.
    let denied = service
        .resolve_approval(&baseline_id, ApprovalDecision::Deny)
        .map_err(|e| format!("resolve deny: {e}"))?;
    assert_eq!(denied["status"], "denied");
    let stored = service
        .approvals()
        .get(&baseline_id)
        .map_err(|e| format!("get: {e}"))?
        .ok_or("card missing")?;
    assert_eq!(stored.status, ApprovalStatus::Denied);

    // Verify approval card file permissions are strictly 0600 in a 0700 directory.
    let card_mode = fs::symlink_metadata(approvals_dir.join(format!("{baseline_id}.json")))
        .map_err(|e| format!("stat card: {e}"))?
        .mode()
        & 0o7777;
    assert_eq!(card_mode, 0o600);

    Ok(())
}

#[test]
fn stdio_bridge_enforces_missing_policy_off_and_bridges_over_control_sock() -> Result<(), String> {
    let temp = new_staged_dir("std")?;
    let missing_policy = temp.path().join("missing-mcp-policy.toml");
    let cfg = MakerServiceConfig::new(
        temp.path().to_path_buf(),
        missing_policy,
        temp.path().join("cfg").join("maker.toml"),
        temp.path().join("approvals"),
    );
    let service = MakerService::new(MockBackend::new(), cfg);

    // Missing policy -> tools/list returns [] and tools/call returns POLICY_OFF.
    let input = concat!(
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\",\"params\":{}}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"owo_maker_status\",\"arguments\":{}}}\n"
    );
    let mut out = Vec::new();
    let mut err = Vec::new();
    run_maker_mcp_stdio(
        BufReader::new(Cursor::new(input.as_bytes())),
        &mut out,
        &mut err,
        &service,
    )
    .map_err(|e| format!("stdio: {e}"))?;

    let lines: Vec<Value> = String::from_utf8(out)
        .map_err(|e| format!("utf8: {e}"))?
        .lines()
        .map(|l| serde_json::from_str(l).map_err(|e| format!("json: {e}")))
        .collect::<Result<_, _>>()?;
    assert_eq!(lines.len(), 3);
    assert_eq!(lines[0]["result"]["serverInfo"]["name"], "owo-maker");
    assert_eq!(lines[1]["result"]["tools"], json!([]));
    assert_eq!(lines[2]["result"]["isError"], true);
    assert!(
        lines[2]["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_default()
            .contains(ERROR_CODE_POLICY_OFF)
    );

    // Now test stdio -> control.sock bridge with a valid policy and profile denylist!
    let policy_path = write_private_policy(
        temp.path(),
        r#"
schema_version = 1
default_action = "off"

[services.maker]
mode = "read-only"

[profiles.maker]
tool_denylist = ["owo_maker_ecad_inspect"]
[profiles.maker.services]
maker = "read-only"
"#,
    )?;
    let sock_path = temp.path().join("s").join("c.sock");
    let listener = UnixIpcListener::bind(&sock_path).map_err(|e| format!("bind: {e}"))?;
    let mut sock_cfg = MakerServiceConfig::new(
        temp.path().to_path_buf(),
        policy_path,
        temp.path().join("cfg").join("maker.toml"),
        temp.path().join("approvals"),
    );
    sock_cfg.profile = Some("maker".to_owned());
    let sock_service = Arc::new(MakerService::new(MockBackend::new(), sock_cfg));
    let gate = ConnectionGate::new(4);

    let sock_for_bridge = sock_path.clone();
    let bridge_thread = std::thread::spawn(move || -> Result<Vec<Value>, String> {
        let reqs = concat!(
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{}}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"owo_maker_ecad_inspect\",\"arguments\":{}}}\n"
        );
        let mut out = Vec::new();
        let mut err = Vec::new();
        run_maker_mcp_socket_bridge(
            BufReader::new(Cursor::new(reqs.as_bytes())),
            &mut out,
            &mut err,
            &sock_for_bridge,
            Duration::from_secs(5),
        )
        .map_err(|e| format!("socket bridge: {e}"))?;
        String::from_utf8(out)
            .map_err(|e| format!("utf8: {e}"))?
            .lines()
            .map(|l| serde_json::from_str(l).map_err(|e| format!("json: {e}")))
            .collect()
    });

    let srv = serve_next(&listener, &sock_service, &gate, Duration::from_secs(5))
        .map_err(|e| format!("serve_next: {e}"))?
        .ok_or("missing server handle")?;
    let responses = bridge_thread
        .join()
        .map_err(|_| "bridge thread panicked".to_owned())??;
    srv.join()
        .map_err(|_| "server thread panicked".to_owned())?;

    assert_eq!(responses.len(), 2);
    assert!(responses[0]["result"]["tools"].is_array());
    assert_eq!(responses[1]["result"]["isError"], true);
    assert!(
        responses[1]["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_default()
            .contains(ERROR_CODE_POLICY_DENIED)
    );

    Ok(())
}

#[test]
fn prompt_user_mode_expired_ttl_blender_baseline_and_ecad_export_guard() -> Result<(), String> {
    let temp = new_staged_dir("rev4")?;

    // 1. PromptUser mode stages cards on fresh non-baseline write outputs, and TTL=0 expires fail-closed.
    let prompt_policy = write_private_policy(
        temp.path(),
        r#"
schema_version = 1
default_action = "off"
[services.maker]
mode = "prompt-user"
"#,
    )?;
    let approvals_dir = temp.path().join("approvals");
    let prompt_cfg = MakerServiceConfig::new(
        temp.path().to_path_buf(),
        prompt_policy,
        temp.path().join("cfg").join("maker.toml"),
        approvals_dir.clone(),
    );
    let expiring_store = ApprovalStore::with_ttl(approvals_dir.clone(), 0);
    let prompt_service =
        MakerService::with_approvals(MockBackend::new(), prompt_cfg, expiring_store);

    let staged = prompt_service.invoke_tool(
        "owo_maker_mcad_build",
        &json!({ "target": "pad", "output_dir": "fresh-prompt-out" }),
    );
    assert!(!staged.is_error);
    let staged_json: Value =
        serde_json::from_str(&staged.content[0].text).map_err(|e| format!("json: {e}"))?;
    assert_eq!(staged_json["status"], "pending_approval");
    let expired_id = staged_json["approval_id"]
        .as_str()
        .ok_or("missing approval_id")?;
    assert!(
        prompt_service
            .resolve_approval(expired_id, ApprovalDecision::Approve)
            .is_err(),
        "expired approval card must fail closed on resolve"
    );

    // 2. Allow mode: ecad_export reading existing pcb_path into fresh output_dir executes directly (no false positive),
    //    while blender_render targeting an existing baseline .step via renders[].output_path escalates to approval!
    let allow_policy = write_private_policy(
        temp.path(),
        r#"
schema_version = 1
default_action = "off"
[services.maker]
mode = "allow"
"#,
    )?;
    fs::write(temp.path().join("board.kicad_pcb"), "(kicad_pcb)")
        .map_err(|e| format!("write pcb: {e}"))?;
    fs::write(temp.path().join("frozen.step"), "ISO-10303-21;")
        .map_err(|e| format!("write step: {e}"))?;

    let allow_cfg = MakerServiceConfig::new(
        temp.path().to_path_buf(),
        allow_policy,
        temp.path().join("cfg").join("maker.toml"),
        temp.path().join("approvals2"),
    );
    let allow_service = MakerService::new(MockBackend::new(), allow_cfg);

    let export_res = allow_service.invoke_tool(
        "owo_maker_ecad_export",
        &json!({
            "pcb_path": "board.kicad_pcb",
            "output_dir": "fresh-cam-out",
            "formats": ["gerbers"]
        }),
    );
    assert!(!export_res.is_error);
    let export_json: Value =
        serde_json::from_str(&export_res.content[0].text).map_err(|e| format!("json: {e}"))?;
    assert_eq!(export_json["tool"], "ecad_export");

    let render_res = allow_service.invoke_tool(
        "owo_maker_blender_render",
        &json!({
            "inputs": [{ "name": "shell", "path": "frozen.step" }],
            "renders": [{
                "name": "hero",
                "output_path": "frozen.step",
                "camera_location_mm": [100.0, -100.0, 80.0],
                "camera_target_mm": [0.0, 0.0, 0.0],
                "width": 640,
                "height": 480,
                "samples": 16,
                "engine": "CYCLES",
                "use_denoising": true
            }]
        }),
    );
    assert!(!render_res.is_error);
    let render_json: Value =
        serde_json::from_str(&render_res.content[0].text).map_err(|e| format!("json: {e}"))?;
    assert_eq!(render_json["status"], "pending_approval");

    Ok(())
}

#[test]
fn owo_maker_dfm_check_mcp_tool_runs_offline_under_read_only_and_enforces_policy()
-> Result<(), String> {
    let temp = new_staged_dir("ipc-dfm")?;
    let board_dir = temp.path().join("board");
    let gerbers = board_dir.join("gerbers");
    fs::create_dir_all(&gerbers).map_err(|e| format!("mkdir gerbers: {e}"))?;
    fs::write(gerbers.join("board-F_Cu.gtl"), "G04 Top*\nM02*\n")
        .map_err(|e| format!("write gtl: {e}"))?;
    fs::write(gerbers.join("board-F_Mask.gts"), "G04 Mask*\nM02*\n")
        .map_err(|e| format!("write gts: {e}"))?;
    fs::write(gerbers.join("board-Edge_Cuts.gm1"), "G04 Edge*\nM02*\n")
        .map_err(|e| format!("write gm1: {e}"))?;
    fs::write(
        gerbers.join("board.drl"),
        "M48\nMETRIC,TZ\nT1C0.3500\n%\nT1\nX10Y10\nM30\n",
    )
    .map_err(|e| format!("write drl: {e}"))?;
    fs::write(
        board_dir.join("enclosure.step"),
        "ISO-10303-21;\nDATA;\n#1 = MANIFOLD_SOLID_BREP('s',#2);\nENDSEC;\nEND-ISO-10303-21;\n",
    )
    .map_err(|e| format!("write step: {e}"))?;

    let policy_path = write_private_policy(
        temp.path(),
        r#"
schema_version = 1
default_action = "off"
[services.maker]
mode = "read-only"
"#,
    )?;

    let cfg = MakerServiceConfig::new(
        temp.path().to_path_buf(),
        policy_path,
        temp.path().join("cfg").join("maker.toml"),
        temp.path().join("approvals"),
    );
    let service = MakerService::new(MockBackend::new(), cfg);

    // Advertised in read-only mode as read_only=true, destructive=false.
    let tools = service.list_tools();
    let dfm_def = tools
        .iter()
        .find(|t| t.name == "owo_maker_dfm_check")
        .ok_or("owo_maker_dfm_check missing from read-only tool catalog")?;
    assert!(dfm_def.read_only);
    assert!(!dfm_def.destructive);

    // Passing invocation with inline metrics returns passed=true, allow_cloud_upload=false.
    let pass_res = service.invoke_tool(
        "owo_maker_dfm_check",
        &json!({
            "profile": "pcbway",
            "dir": "board",
            "metrics": {
                "min_wall_thickness_mm": 1.2,
                "min_trace_width_mm": 0.2,
                "min_trace_space_mm": 0.2,
                "min_annular_ring_mm": 0.2,
                "min_solder_mask_dam_mm": 0.15
            }
        }),
    );
    assert!(!pass_res.is_error, "unexpected error: {:?}", pass_res);
    let pass_json: Value =
        serde_json::from_str(&pass_res.content[0].text).map_err(|e| format!("json: {e}"))?;
    assert_eq!(pass_json["passed"], true);
    assert_eq!(pass_json["local_only"], true);
    assert_eq!(pass_json["allow_cloud_upload"], false);
    assert_eq!(pass_json["profile"], "pcbway");

    // Path traversal via '..' MUST fail closed.
    let escape_res = service.invoke_tool(
        "owo_maker_dfm_check",
        &json!({
            "profile": "pcbway",
            "dir": "../outside"
        }),
    );
    assert!(escape_res.is_error);

    // Invalid profile MUST fail closed.
    let bad_prof_res = service.invoke_tool(
        "owo_maker_dfm_check",
        &json!({
            "profile": "unknown"
        }),
    );
    assert!(bad_prof_res.is_error);

    Ok(())
}

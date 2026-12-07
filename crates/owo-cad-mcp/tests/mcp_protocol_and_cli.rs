//! TDD integration tests covering JSON-RPC 2.0 stdio transport, 12-tool registry,
//! `--read-only` policy enforcement, secret redaction, real binary CLI parity,
//! `Cargo.lock` zero-network/zero-async guard, 8-client README completeness,
//! and Step 4 security regression checks.

#![forbid(unsafe_code)]

use std::fs;
use std::io::{BufReader, Cursor, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;

use owo_cad_fs::{StagedTempDir, resolve_staging_root};
use owo_cad_mcp::{
    CadToolBackend, CliCommand, DispatchOutcome, LocalCadBackend, LogLevel, MAX_FRAME_BYTES,
    SERVER_NAME, ServerConfig, StructuredStderrLogger, ToolDomainError, dispatch_tool_call,
    parse_cli_args, redact_json_value, run_mcp_io, tool_definitions_json, validate_against_schema,
};
use serde_json::{Value, json};

const EXPECTED_12_TOOLS: [&str; 12] = [
    "cad_status",
    "ecad_inspect",
    "ecad_test_connections",
    "ecad_route",
    "ecad_check_drc",
    "ecad_export",
    "mcad_build",
    "mcad_inspect",
    "blender_verify",
    "blender_render",
    "fab_pack_pcbway",
    "fab_pack_bambu",
];

const EXPECTED_WRITE_TOOLS: [&str; 6] = [
    "ecad_route",
    "ecad_export",
    "mcad_build",
    "blender_render",
    "fab_pack_pcbway",
    "fab_pack_bambu",
];

struct MockBackend {
    calls: Mutex<Vec<(String, Value)>>,
}

impl MockBackend {
    fn new() -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
        }
    }

    fn call_count(&self) -> usize {
        self.calls
            .lock()
            .map(|guard| guard.len())
            .unwrap_or_default()
    }
}

impl CadToolBackend for MockBackend {
    fn call_tool(
        &self,
        tool_name: &str,
        arguments: &Value,
        config: &ServerConfig,
    ) -> Result<Value, ToolDomainError> {
        if let Ok(mut guard) = self.calls.lock() {
            guard.push((tool_name.to_owned(), arguments.clone()));
        }
        if arguments
            .get("pcb_path")
            .and_then(Value::as_str)
            .is_some_and(|p| p.contains("trigger-domain-error"))
        {
            return Err(ToolDomainError::new(
                "ECAD_DRC_FAILED",
                "simulated domain error",
            ));
        }
        Ok(json!({
            "tool": tool_name,
            "workspace": config.workspace_root.display().to_string(),
            "echo": arguments,
        }))
    }
}

fn workspace_root_from_manifest() -> Result<PathBuf, String> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .ok_or_else(|| format!("failed to locate workspace root from {manifest_dir:?}"))
}

fn repo_root_from_manifest() -> Result<PathBuf, String> {
    let workspace = workspace_root_from_manifest()?;
    workspace
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .ok_or_else(|| format!("failed to locate repo root from {workspace:?}"))
}

fn parse_json_lines(bytes: &[u8], stream_label: &str) -> Result<Vec<Value>, String> {
    let text =
        std::str::from_utf8(bytes).map_err(|err| format!("{stream_label} not utf8: {err}"))?;
    let mut out = Vec::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let val: Value = serde_json::from_str(line)
            .map_err(|err| format!("{stream_label} line not valid JSON ({line}): {err}"))?;
        out.push(val);
    }
    Ok(out)
}

fn assert_recursive_additional_properties_false(schema: &Value, path: &str) {
    if let Some(obj) = schema.as_object() {
        if obj.get("type").and_then(Value::as_str) == Some("object") {
            assert_eq!(
                obj.get("additionalProperties"),
                Some(&json!(false)),
                "object schema at {path} must enforce additionalProperties: false"
            );
        }
        if let Some(props) = obj.get("properties").and_then(Value::as_object) {
            for (key, prop_schema) in props {
                assert_recursive_additional_properties_false(prop_schema, &format!("{path}.{key}"));
            }
        }
        if let Some(items) = obj.get("items") {
            assert_recursive_additional_properties_false(items, &format!("{path}[]"));
        }
    }
}

fn run_session(
    input_lines: &[String],
    read_only: bool,
) -> Result<(Vec<Value>, Vec<Value>, MockBackend), String> {
    let mut raw_input = String::new();
    for line in input_lines {
        raw_input.push_str(line);
        raw_input.push('\n');
    }
    let reader = BufReader::new(Cursor::new(raw_input.into_bytes()));
    let mut stdout_buf = Vec::new();
    let mut stderr_buf = Vec::new();
    let backend = MockBackend::new();
    let config = ServerConfig::new(PathBuf::from("."), read_only);

    run_mcp_io(reader, &mut stdout_buf, &mut stderr_buf, &backend, &config)
        .map_err(|err| format!("run_mcp_io failed: {err}"))?;

    let stdout_msgs = parse_json_lines(&stdout_buf, "stdout")?;
    let stderr_msgs = parse_json_lines(&stderr_buf, "stderr")?;
    Ok((stdout_msgs, stderr_msgs, backend))
}

#[test]
fn mcp_initialize_notifications_ping_and_tools_list() -> Result<(), String> {
    let lines = vec![
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": { "name": "test", "version": "1.0" } }
        })
        .to_string(),
        json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        })
        .to_string(),
        json!({
            "jsonrpc": "2.0",
            "id": "ping-1",
            "method": "ping"
        })
        .to_string(),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list"
        })
        .to_string(),
    ];

    let (responses, _logs, _backend) = run_session(&lines, false)?;
    assert_eq!(
        responses.len(),
        3,
        "notification must emit zero stdout lines; got {responses:?}"
    );

    let init = &responses[0];
    assert_eq!(init["id"], json!(1));
    assert_eq!(init["result"]["protocolVersion"], json!("2025-03-26"));
    assert_eq!(init["result"]["capabilities"], json!({ "tools": {} }));
    assert_eq!(init["result"]["serverInfo"]["name"], json!(SERVER_NAME));
    assert_eq!(
        init["result"]["serverInfo"]["version"],
        json!(env!("CARGO_PKG_VERSION"))
    );

    let ping = &responses[1];
    assert_eq!(ping["id"], json!("ping-1"));
    assert_eq!(ping["result"], json!({}));

    let tools_resp = &responses[2];
    let tools = tools_resp["result"]["tools"]
        .as_array()
        .ok_or("tools/list missing tools array")?;
    assert_eq!(tools.len(), 12);

    let names: Vec<&str> = tools
        .iter()
        .filter_map(|t| t.get("name").and_then(Value::as_str))
        .collect();
    assert_eq!(names, EXPECTED_12_TOOLS);

    for tool in tools {
        let name = tool["name"].as_str().unwrap_or("<unnamed>");
        assert_eq!(
            tool["annotations"]["openWorldHint"],
            json!(false),
            "openWorldHint must be false on tool {name}"
        );
        assert_recursive_additional_properties_false(&tool["inputSchema"], name);
    }

    Ok(())
}

#[test]
fn mcp_error_codes_and_one_mib_overflow_drain_recovery() -> Result<(), String> {
    let oversized_frame = "x".repeat(MAX_FRAME_BYTES + 4096);
    let lines = vec![
        "{invalid json".to_owned(),
        json!(["batch_not_object"]).to_string(),
        json!({ "jsonrpc": "2.0", "id": 10, "method": "does/not_exist" }).to_string(),
        json!({ "jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": { "name": "cad_status", "arguments": "not-an-object" } }).to_string(),
        oversized_frame,
        json!({ "jsonrpc": "2.0", "id": 12, "method": "ping" }).to_string(),
    ];

    let (responses, _logs, _backend) = run_session(&lines, false)?;
    assert_eq!(responses.len(), 6, "responses: {responses:?}");
    assert_eq!(responses[0]["error"]["code"], json!(-32700));
    assert_eq!(responses[1]["error"]["code"], json!(-32600));
    assert_eq!(responses[2]["id"], json!(10));
    assert_eq!(responses[2]["error"]["code"], json!(-32601));
    assert_eq!(responses[3]["id"], json!(11));
    assert_eq!(responses[3]["error"]["code"], json!(-32602));
    assert_eq!(responses[4]["error"]["code"], json!(-32700));
    assert_eq!(responses[5]["id"], json!(12));
    assert_eq!(responses[5]["result"], json!({}));

    Ok(())
}

#[test]
fn recursive_additional_properties_false_rejects_nested_and_step_converter_cmd()
-> Result<(), String> {
    let lines = vec![
        json!({
            "jsonrpc": "2.0",
            "id": 20,
            "method": "tools/call",
            "params": {
                "name": "cad_status",
                "arguments": { "unexpected_top_level": true }
            }
        })
        .to_string(),
        json!({
            "jsonrpc": "2.0",
            "id": 21,
            "method": "tools/call",
            "params": {
                "name": "blender_verify",
                "arguments": {
                    "inputs": [
                        {
                            "name": "Shell",
                            "path": "hardware/mcad/shell.step",
                            "step_converter_cmd": ["/bin/sh", "-c", "id"]
                        }
                    ]
                }
            }
        })
        .to_string(),
    ];

    let (responses, _logs, backend) = run_session(&lines, true)?;
    assert_eq!(responses.len(), 2);
    assert_eq!(responses[0]["error"]["code"], json!(-32602));
    assert_eq!(responses[1]["error"]["code"], json!(-32602));
    assert_eq!(
        backend.call_count(),
        0,
        "invalid schemas (including step_converter_cmd injection) must never invoke backend"
    );

    let schema = json!({
        "type": "object",
        "properties": {
            "nested": {
                "type": "object",
                "properties": { "ok": { "type": "boolean" } },
                "additionalProperties": false
            }
        },
        "additionalProperties": false
    });
    assert!(validate_against_schema(&json!({"nested": {"ok": true}}), &schema).is_ok());
    assert!(
        validate_against_schema(&json!({"nested": {"ok": true, "extra": 1}}), &schema).is_err()
    );

    Ok(())
}

#[test]
fn read_only_mode_blocks_write_tools_and_drc_save_board_only() -> Result<(), String> {
    let mut lines = Vec::new();
    for (idx, tool_name) in EXPECTED_WRITE_TOOLS.iter().enumerate() {
        lines.push(
            json!({
                "jsonrpc": "2.0",
                "id": idx + 1,
                "method": "tools/call",
                "params": { "name": tool_name, "arguments": {} }
            })
            .to_string(),
        );
    }
    lines.push(
        json!({
            "jsonrpc": "2.0",
            "id": 100,
            "method": "tools/call",
            "params": {
                "name": "ecad_check_drc",
                "arguments": { "pcb_path": "board.kicad_pcb", "save_board": true }
            }
        })
        .to_string(),
    );
    lines.push(
        json!({
            "jsonrpc": "2.0",
            "id": 101,
            "method": "tools/call",
            "params": {
                "name": "ecad_check_drc",
                "arguments": { "pcb_path": "board.kicad_pcb", "save_board": false }
            }
        })
        .to_string(),
    );
    lines.push(
        json!({
            "jsonrpc": "2.0",
            "id": 102,
            "method": "tools/call",
            "params": {
                "name": "ecad_check_drc",
                "arguments": { "pcb_path": "trigger-domain-error.kicad_pcb", "save_board": false }
            }
        })
        .to_string(),
    );

    let (responses, _logs, backend) = run_session(&lines, true)?;
    assert_eq!(responses.len(), EXPECTED_WRITE_TOOLS.len() + 3);

    for resp in &responses[..EXPECTED_WRITE_TOOLS.len() + 1] {
        assert_eq!(resp["result"]["isError"], json!(true), "resp={resp:?}");
        let text = resp["result"]["content"][0]["text"]
            .as_str()
            .ok_or("missing content text")?;
        let payload: Value =
            serde_json::from_str(text).map_err(|err| format!("content not json: {err}"))?;
        assert_eq!(payload["error_code"], json!("READ_ONLY_MODE"));
    }

    let drc_readonly_ok = &responses[EXPECTED_WRITE_TOOLS.len() + 1];
    assert_eq!(drc_readonly_ok["result"]["isError"], json!(false));

    let drc_domain_err = &responses[EXPECTED_WRITE_TOOLS.len() + 2];
    assert_eq!(drc_domain_err["result"]["isError"], json!(true));
    let err_text = drc_domain_err["result"]["content"][0]["text"]
        .as_str()
        .ok_or("missing domain error text")?;
    let err_payload: Value =
        serde_json::from_str(err_text).map_err(|err| format!("domain err json: {err}"))?;
    assert_eq!(err_payload["error_code"], json!("ECAD_DRC_FAILED"));

    assert_eq!(
        backend.call_count(),
        2,
        "only the two read-only ecad_check_drc calls should reach backend"
    );

    let ro_tools = tool_definitions_json(true);
    let rw_tools = tool_definitions_json(false);
    assert_eq!(ro_tools.len(), 6);
    assert_eq!(rw_tools.len(), 12);

    let drc_rw = rw_tools
        .iter()
        .find(|t| t["name"] == "ecad_check_drc")
        .ok_or("missing ecad_check_drc in rw")?;
    assert_eq!(drc_rw["annotations"]["readOnlyHint"], json!(false));
    let drc_ro = ro_tools
        .iter()
        .find(|t| t["name"] == "ecad_check_drc")
        .ok_or("missing ecad_check_drc in ro")?;
    assert_eq!(drc_ro["annotations"]["readOnlyHint"], json!(true));

    let direct_ro = LocalCadBackend.call_tool(
        "ecad_route",
        &json!({}),
        &ServerConfig::new(PathBuf::from("."), true),
    );
    match direct_ro {
        Err(err) => assert_eq!(err.error_code, "READ_ONLY_MODE"),
        Ok(val) => return Err(format!("expected READ_ONLY_MODE, got {val:?}")),
    }

    Ok(())
}

#[test]
fn stderr_logger_redacts_secrets_recursively_and_protects_envelope() -> Result<(), String> {
    let raw = json!({
        "service": "spoofed-service",
        "api_key": "super-secret-1",
        "nested": {
            "authToken": "tok-2",
            "userPassword": "pw-3",
            "Authorization": "Bearer abc",
            "client_secret": "sec-4",
            "safe_field": "kept"
        },
        "items": [
            { "access_token": "tok-5", "name": "pcb" }
        ]
    });
    let redacted = redact_json_value(&raw);
    assert_eq!(redacted["api_key"], json!("[redacted]"));
    assert_eq!(redacted["nested"]["authToken"], json!("[redacted]"));
    assert_eq!(redacted["nested"]["userPassword"], json!("[redacted]"));
    assert_eq!(redacted["nested"]["Authorization"], json!("[redacted]"));
    assert_eq!(redacted["nested"]["client_secret"], json!("[redacted]"));
    assert_eq!(redacted["nested"]["safe_field"], json!("kept"));
    assert_eq!(redacted["items"][0]["access_token"], json!("[redacted]"));
    assert_eq!(redacted["items"][0]["name"], json!("pcb"));

    let mut sink = Vec::new();
    let mut logger = StructuredStderrLogger::new(&mut sink);
    logger.log(LogLevel::Info, "secret_test", raw);
    let logged = String::from_utf8(sink).map_err(|err| format!("utf8: {err}"))?;
    assert!(!logged.contains("super-secret-1"));
    assert!(!logged.contains("tok-2"));
    assert!(!logged.contains("pw-3"));
    assert!(!logged.contains("Bearer abc"));
    assert!(!logged.contains("sec-4"));
    assert!(!logged.contains("tok-5"));
    assert!(logged.contains("[redacted]"));
    let parsed: Value =
        serde_json::from_str(logged.trim()).map_err(|err| format!("invalid json log: {err}"))?;
    assert_eq!(parsed["service"], json!(SERVER_NAME));
    assert_eq!(parsed["event"], json!("secret_test"));

    Ok(())
}

#[test]
fn real_binary_cli_parity_and_stdio_smoke() -> Result<(), String> {
    let bin = PathBuf::from(env!("CARGO_BIN_EXE_owo-cad-mcp"));
    let workspace_root = workspace_root_from_manifest()?;
    let repo_root = repo_root_from_manifest()?;
    let staging_parent = resolve_staging_root(&workspace_root)
        .map_err(|err| format!("resolve_staging_root failed: {err}"))?;
    let test_tmp = StagedTempDir::create(&staging_parent, "mcp-cli-smoke")
        .map_err(|err| format!("StagedTempDir::create failed: {err}"))?;

    let tools_out = Command::new(&bin)
        .env("OWO_CAD_TMPDIR", test_tmp.path())
        .args(["tools", "--json"])
        .output()
        .map_err(|err| format!("run tools --json failed: {err}"))?;
    assert!(
        tools_out.status.success(),
        "tools --json failed: {}",
        String::from_utf8_lossy(&tools_out.stderr)
    );
    let tools_json: Value = serde_json::from_slice(&tools_out.stdout)
        .map_err(|err| format!("tools --json invalid json: {err}"))?;
    assert_eq!(
        tools_json["tools"].as_array().map(Vec::len),
        Some(12),
        "tools --json must return 12 tools"
    );

    let ro_tools_out = Command::new(&bin)
        .env("OWO_CAD_TMPDIR", test_tmp.path())
        .args(["tools", "--read-only", "--json"])
        .output()
        .map_err(|err| format!("run tools --read-only --json failed: {err}"))?;
    assert!(ro_tools_out.status.success());
    let ro_tools_json: Value = serde_json::from_slice(&ro_tools_out.stdout)
        .map_err(|err| format!("tools --read-only --json invalid json: {err}"))?;
    assert_eq!(ro_tools_json["tools"].as_array().map(Vec::len), Some(6));

    let doctor_out = Command::new(&bin)
        .env("OWO_CAD_TMPDIR", test_tmp.path())
        .args(["doctor", "--workspace"])
        .arg(&repo_root)
        .arg("--json")
        .output()
        .map_err(|err| format!("run doctor --json failed: {err}"))?;
    assert!(
        doctor_out.status.success(),
        "doctor --json failed: {}",
        String::from_utf8_lossy(&doctor_out.stderr)
    );
    let doctor_json: Value = serde_json::from_slice(&doctor_out.stdout)
        .map_err(|err| format!("doctor --json invalid json: {err}"))?;
    assert_eq!(doctor_json["server"], json!(SERVER_NAME));
    assert!(doctor_json["toolchains"].is_object());

    let call_status_out = Command::new(&bin)
        .env("OWO_CAD_TMPDIR", test_tmp.path())
        .args(["call", "cad_status", "--workspace"])
        .arg(&repo_root)
        .args(["--json", "{}"])
        .output()
        .map_err(|err| format!("run call cad_status failed: {err}"))?;
    assert!(call_status_out.status.success());
    let call_status_json: Value = serde_json::from_slice(&call_status_out.stdout)
        .map_err(|err| format!("call cad_status invalid json: {err}"))?;
    assert_eq!(call_status_json["server"], json!(SERVER_NAME));

    let blocked_call = Command::new(&bin)
        .env("OWO_CAD_TMPDIR", test_tmp.path())
        .args(["call", "ecad_route", "--workspace"])
        .arg(&repo_root)
        .args(["--read-only", "--json", "{}"])
        .output()
        .map_err(|err| format!("run blocked call failed: {err}"))?;
    assert!(!blocked_call.status.success());
    let blocked_json: Value = serde_json::from_slice(&blocked_call.stdout)
        .map_err(|err| format!("blocked call invalid json: {err}"))?;
    assert_eq!(blocked_json["error_code"], json!("READ_ONLY_MODE"));

    let mut child = Command::new(&bin)
        .env("OWO_CAD_TMPDIR", test_tmp.path())
        .arg("--workspace")
        .arg(&repo_root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| format!("spawn stdio mcp failed: {err}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        let reqs = format!(
            "{}\n{}\n{}\n",
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}),
            json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"cad_status","arguments":{}}}),
        );
        stdin
            .write_all(reqs.as_bytes())
            .map_err(|err| format!("write stdin failed: {err}"))?;
    }

    let stdio_out = child
        .wait_with_output()
        .map_err(|err| format!("wait stdio mcp failed: {err}"))?;
    assert!(stdio_out.status.success());
    let resp_lines = parse_json_lines(&stdio_out.stdout, "stdio stdout")?;
    assert_eq!(resp_lines.len(), 2);
    assert_eq!(
        resp_lines[0]["result"]["serverInfo"]["name"],
        json!(SERVER_NAME)
    );
    assert_eq!(resp_lines[1]["result"]["isError"], json!(false));

    Ok(())
}

#[test]
fn cargo_lock_has_zero_forbidden_network_or_async_crates() -> Result<(), String> {
    let lock_path = workspace_root_from_manifest()?.join("Cargo.lock");
    let raw = fs::read_to_string(&lock_path)
        .map_err(|err| format!("failed to read {lock_path:?}: {err}"))?;
    let parsed: toml::Value =
        toml::from_str(&raw).map_err(|err| format!("failed to parse Cargo.lock: {err}"))?;
    let packages = parsed
        .get("package")
        .and_then(toml::Value::as_array)
        .ok_or("Cargo.lock missing [[package]] array")?;

    let forbidden = [
        "rmcp",
        "tokio",
        "async-std",
        "reqwest",
        "hyper",
        "ureq",
        "curl",
        "rustls",
        "native-tls",
        "openssl",
        "tungstenite",
        "socket2",
        "axum",
    ];

    let mut violations = Vec::new();
    for pkg in packages {
        if let Some(name) = pkg.get("name").and_then(toml::Value::as_str)
            && forbidden
                .iter()
                .any(|banned| name == *banned || name.starts_with(&format!("{banned}-")))
        {
            violations.push(name.to_owned());
        }
    }

    assert!(
        violations.is_empty(),
        "forbidden network/async crates found in Cargo.lock: {violations:?}"
    );
    Ok(())
}

#[test]
fn readme_documents_all_eight_clients_twelve_tools_and_coexistence() -> Result<(), String> {
    let readme_path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("README.md");
    let readme = fs::read_to_string(&readme_path)
        .map_err(|err| format!("failed to read {readme_path:?}: {err}"))?;

    for client in [
        "Claude Code",
        "Antigravity",
        "Codex CLI",
        "OpenCode",
        "Cursor",
        "Windsurf",
        "Zed",
        "Goose",
    ] {
        assert!(
            readme.contains(client),
            "hardware/cad-mcp/README.md missing MCP client section: {client}"
        );
    }

    for tool in EXPECTED_12_TOOLS {
        assert!(
            readme.contains(tool),
            "hardware/cad-mcp/README.md missing tool documentation: {tool}"
        );
    }

    assert!(readme.contains("owo-cad"), "missing owo-cad client key");
    assert!(
        readme.contains("owo-terminal"),
        "missing owo-terminal coexistence documentation"
    );
    assert!(
        readme.contains("--read-only"),
        "missing --read-only registration example"
    );

    Ok(())
}

#[test]
fn transport_edge_cases_crlf_eof_utf8_and_strict_jsonrpc() -> Result<(), String> {
    let mut raw = Vec::new();
    raw.extend_from_slice(b"\r\n");
    raw.extend_from_slice(b"\xff\xfe\xfd\n");
    raw.extend_from_slice(br#"{"jsonrpc":"1.0","id":1,"method":"ping"}"#);
    raw.extend_from_slice(b"\r\n");
    raw.extend_from_slice(br#"{"id":2,"method":"ping"}"#);
    raw.push(b'\n');
    raw.extend_from_slice(br#"{}"#);
    raw.push(b'\n');
    raw.extend_from_slice(br#"{"jsonrpc":"2.0","id":{"bad":true},"method":"ping"}"#);
    raw.push(b'\n');
    raw.extend_from_slice(br#"{"jsonrpc":"2.0","id":99,"method":"ping"}"#);

    let reader = BufReader::new(Cursor::new(raw));
    let mut stdout_buf = Vec::new();
    let mut stderr_buf = Vec::new();
    let backend = MockBackend::new();
    let config = ServerConfig::new(PathBuf::from("."), false);

    run_mcp_io(reader, &mut stdout_buf, &mut stderr_buf, &backend, &config)
        .map_err(|err| format!("run_mcp_io failed: {err}"))?;

    let responses = parse_json_lines(&stdout_buf, "stdout")?;
    assert_eq!(responses.len(), 6, "responses={responses:?}");
    assert_eq!(responses[0]["error"]["code"], json!(-32700));
    assert_eq!(responses[1]["id"], json!(1));
    assert_eq!(responses[1]["error"]["code"], json!(-32600));
    assert_eq!(responses[2]["id"], json!(2));
    assert_eq!(responses[2]["error"]["code"], json!(-32600));
    assert_eq!(responses[3]["id"], Value::Null);
    assert_eq!(responses[3]["error"]["code"], json!(-32600));
    assert_eq!(responses[4]["error"]["code"], json!(-32600));
    assert_eq!(responses[5]["id"], json!(99));
    assert_eq!(responses[5]["result"], json!({}));

    Ok(())
}

#[test]
fn local_backend_rejects_forbidden_temp_traversal_and_leaf_escapes() -> Result<(), String> {
    let repo_root = repo_root_from_manifest()?;
    let config = ServerConfig::new(repo_root, false);
    let backend = LocalCadBackend;

    let tmp_res = dispatch_tool_call(
        &backend,
        &config,
        "ecad_inspect",
        &json!({ "pcb_path": "/tmp/forbidden.kicad_pcb" }),
    );
    match tmp_res {
        DispatchOutcome::DomainError(err) => assert_eq!(err.error_code, "FORBIDDEN_TEMP_PATH"),
        other => return Err(format!("expected FORBIDDEN_TEMP_PATH, got {other:?}")),
    }

    let trav_res = dispatch_tool_call(
        &backend,
        &config,
        "ecad_inspect",
        &json!({ "pcb_path": "../escape.kicad_pcb" }),
    );
    match trav_res {
        DispatchOutcome::DomainError(err) => assert_eq!(err.error_code, "INVALID_PATH"),
        other => return Err(format!("expected INVALID_PATH, got {other:?}")),
    }

    let bad_prefix = dispatch_tool_call(
        &backend,
        &config,
        "ecad_export",
        &json!({
            "pcb_path": "board.kicad_pcb",
            "output_dir": "out",
            "prefix": "/etc/evil",
            "formats": ["step"]
        }),
    );
    match bad_prefix {
        DispatchOutcome::DomainError(err) => assert_eq!(err.error_code, "INVALID_IDENTIFIER"),
        other => return Err(format!("expected INVALID_IDENTIFIER, got {other:?}")),
    }

    let bad_target = dispatch_tool_call(
        &backend,
        &config,
        "fab_pack_bambu",
        &json!({
            "target_name": "../escape",
            "revision": "rev1",
            "output_dir": "out",
            "preset": "gate1_coupon_plate",
            "blender_inputs": [{ "name": "Part", "path": "part.step" }]
        }),
    );
    match bad_target {
        DispatchOutcome::DomainError(err) => assert_eq!(err.error_code, "INVALID_IDENTIFIER"),
        other => return Err(format!("expected INVALID_IDENTIFIER, got {other:?}")),
    }

    Ok(())
}

#[test]
fn doctor_degrades_cleanly_when_optional_binaries_are_absent() -> Result<(), String> {
    let bin = PathBuf::from(env!("CARGO_BIN_EXE_owo-cad-mcp"));
    let workspace_root = workspace_root_from_manifest()?;
    let repo_root = repo_root_from_manifest()?;
    let staging_parent = resolve_staging_root(&workspace_root)
        .map_err(|err| format!("resolve_staging_root failed: {err}"))?;
    let test_tmp = StagedTempDir::create(&staging_parent, "mcp-doctor-absent")
        .map_err(|err| format!("StagedTempDir::create failed: {err}"))?;

    let out = Command::new(&bin)
        .env("OWO_CAD_TMPDIR", test_tmp.path())
        .env("OWO_KICAD_CLI", "/nonexistent/kicad-cli")
        .env("OWO_BLENDER_BIN", "/nonexistent/blender")
        .env("BAMBU_STUDIO_CLI", "/nonexistent/bambu-studio")
        .args(["doctor", "--workspace"])
        .arg(&repo_root)
        .arg("--json")
        .output()
        .map_err(|err| format!("spawn doctor failed: {err}"))?;

    assert!(
        out.status.success(),
        "doctor must exit 0 even when optional binaries are absent: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let body: Value = serde_json::from_slice(&out.stdout)
        .map_err(|err| format!("doctor stdout not json: {err}"))?;
    assert_eq!(body["toolchains"]["kicad_cli"]["available"], json!(false));
    assert_eq!(body["toolchains"]["blender"]["available"], json!(false));
    assert!(body["toolchains"]["bambu_studio"]["available"].is_boolean());

    Ok(())
}

#[test]
fn cli_parser_handles_flags_and_rejects_flag_swallowing() -> Result<(), String> {
    assert_eq!(
        parse_cli_args(&[])?,
        CliCommand::ServeStdio {
            workspace: PathBuf::from("."),
            read_only: false,
        }
    );
    assert_eq!(
        parse_cli_args(&[
            "--workspace".to_owned(),
            "repo".to_owned(),
            "--read-only".to_owned()
        ])?,
        CliCommand::ServeStdio {
            workspace: PathBuf::from("repo"),
            read_only: true,
        }
    );
    assert_eq!(parse_cli_args(&["--help".to_owned()])?, CliCommand::Help);
    assert_eq!(
        parse_cli_args(&["--version".to_owned()])?,
        CliCommand::Version
    );
    assert!(parse_cli_args(&["unknown-cmd".to_owned()]).is_err());
    assert!(parse_cli_args(&["call".to_owned()]).is_err());
    assert!(parse_cli_args(&["doctor".to_owned(), "--workspace".to_owned()]).is_err());
    // Regression: `--workspace --read-only` must fail closed instead of swallowing `--read-only`.
    assert!(parse_cli_args(&["--workspace".to_owned(), "--read-only".to_owned()]).is_err());
    assert!(
        parse_cli_args(&[
            "call".to_owned(),
            "ecad_route".to_owned(),
            "--workspace".to_owned(),
            "--read-only".to_owned()
        ])
        .is_err()
    );

    Ok(())
}

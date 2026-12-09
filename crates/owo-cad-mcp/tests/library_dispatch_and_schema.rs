//! Integration tests covering the `owo-cad-mcp` internal library crate:
//! 12-tool registry, recursive `additionalProperties: false` schema validation,
//! `dispatch_tool_call` read-only enforcement, `StructuredStderrLogger` secret redaction,
//! `LocalCadBackend` path-traversal & forbidden-temp rejection, `cad_status` degradation,
//! and `Cargo.lock` zero-network/zero-async guard.

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use owo_cad_fs::{StagedTempDir, resolve_staging_root};
use owo_cad_mcp::{
    CadToolBackend, DispatchOutcome, LocalCadBackend, LogLevel, SERVER_NAME, ServerConfig,
    StructuredStderrLogger, ToolDomainError, dispatch_tool_call, redact_json_value,
    tool_definitions_json, validate_against_schema,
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

#[test]
fn twelve_tool_registry_enforces_open_world_false_and_strict_schemas() -> Result<(), String> {
    let rw_tools = tool_definitions_json(false);
    let ro_tools = tool_definitions_json(true);
    assert_eq!(rw_tools.len(), 12);
    assert_eq!(ro_tools.len(), 6);

    let names: Vec<&str> = rw_tools
        .iter()
        .filter_map(|t| t.get("name").and_then(Value::as_str))
        .collect();
    assert_eq!(names, EXPECTED_12_TOOLS);

    for tool in &rw_tools {
        let name = tool["name"].as_str().unwrap_or("<unnamed>");
        assert_eq!(
            tool["annotations"]["openWorldHint"],
            json!(false),
            "openWorldHint must be false on tool {name}"
        );
        assert_recursive_additional_properties_false(&tool["inputSchema"], name);
    }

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

    Ok(())
}

#[test]
fn recursive_additional_properties_false_rejects_nested_and_step_converter_cmd()
-> Result<(), String> {
    let backend = MockBackend::new();
    let config = ServerConfig::new(PathBuf::from("."), true);

    assert!(matches!(
        dispatch_tool_call(
            &backend,
            &config,
            "cad_status",
            &json!({ "unexpected_top_level": true }),
        ),
        DispatchOutcome::InvalidParams(_)
    ));

    assert!(matches!(
        dispatch_tool_call(
            &backend,
            &config,
            "blender_verify",
            &json!({
                "inputs": [
                    {
                        "name": "Shell",
                        "path": "hardware/mcad/shell.step",
                        "step_converter_cmd": ["/bin/sh", "-c", "id"]
                    }
                ]
            }),
        ),
        DispatchOutcome::InvalidParams(_)
    ));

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
    let backend = MockBackend::new();
    let config = ServerConfig::new(PathBuf::from("."), true);

    for tool_name in EXPECTED_WRITE_TOOLS {
        match dispatch_tool_call(&backend, &config, tool_name, &json!({})) {
            DispatchOutcome::DomainError(err) => assert_eq!(err.error_code, "READ_ONLY_MODE"),
            other => {
                return Err(format!(
                    "expected READ_ONLY_MODE for {tool_name}, got {other:?}"
                ));
            }
        }
    }

    match dispatch_tool_call(
        &backend,
        &config,
        "ecad_check_drc",
        &json!({ "pcb_path": "board.kicad_pcb", "save_board": true }),
    ) {
        DispatchOutcome::DomainError(err) => assert_eq!(err.error_code, "READ_ONLY_MODE"),
        other => {
            return Err(format!(
                "expected READ_ONLY_MODE for ecad_check_drc(save_board: true), got {other:?}"
            ));
        }
    }

    match dispatch_tool_call(
        &backend,
        &config,
        "ecad_check_drc",
        &json!({ "pcb_path": "board.kicad_pcb", "save_board": false }),
    ) {
        DispatchOutcome::Success(val) => assert_eq!(val["tool"], json!("ecad_check_drc")),
        other => {
            return Err(format!(
                "expected Ok for ecad_check_drc(save_board: false), got {other:?}"
            ));
        }
    }

    match dispatch_tool_call(
        &backend,
        &config,
        "ecad_check_drc",
        &json!({ "pcb_path": "trigger-domain-error.kicad_pcb", "save_board": false }),
    ) {
        DispatchOutcome::DomainError(err) => assert_eq!(err.error_code, "ECAD_DRC_FAILED"),
        other => return Err(format!("expected ECAD_DRC_FAILED, got {other:?}")),
    }

    assert_eq!(
        backend.call_count(),
        2,
        "only the two read-only ecad_check_drc calls should reach backend"
    );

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
fn local_backend_rejects_forbidden_temp_traversal_and_leaf_escapes() -> Result<(), String> {
    let workspace_root = workspace_root_from_manifest()?;
    let config = ServerConfig::new(workspace_root, false);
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
fn cad_status_degrades_cleanly_on_minimal_workspace() -> Result<(), String> {
    let workspace_root = workspace_root_from_manifest()?;
    let staging_parent = resolve_staging_root(&workspace_root)
        .map_err(|err| format!("resolve_staging_root failed: {err}"))?;
    let empty_workspace = StagedTempDir::create(&staging_parent, "cad-status-degrade")
        .map_err(|err| format!("StagedTempDir::create failed: {err}"))?;

    let backend = LocalCadBackend;
    let config = ServerConfig::new(empty_workspace.path().to_path_buf(), true);
    let body = match dispatch_tool_call(&backend, &config, "cad_status", &json!({})) {
        DispatchOutcome::Success(val) => val,
        other => return Err(format!("cad_status failed: {other:?}")),
    };

    assert_eq!(body["server"], json!(SERVER_NAME));
    assert_eq!(body["read_only"], json!(true));
    assert!(body["toolchains"]["kicad_cli"]["available"].is_boolean());
    assert!(body["toolchains"]["blender"]["available"].is_boolean());
    assert!(body["toolchains"]["bambu_studio"]["available"].is_boolean());
    assert_eq!(body["toolchains"]["build123d"]["available"], json!(false));
    assert_eq!(body["toolchains"]["cairosvg"]["available"], json!(false));
    assert_eq!(body["release_gates"]["loaded"], json!(false));
    assert_eq!(body["board_manifest"]["loaded"], json!(false));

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

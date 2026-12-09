//! Integration and unit tests for the unified `owo-maker` CLI binary.

#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::fs;
use std::io::{BufReader, Cursor};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;

use owo_cad_fs::{StagedTempDir, resolve_staging_root};
use owo_cad_mcp::{CadToolBackend, ServerConfig, ToolDomainError};
use owo_maker_cli::{
    BINARY_NAME, DEFAULT_MACOS_FREECAD_BIN, DEFAULT_MACOS_FREECAD_CMD, ENV_OWO_FREECAD_BIN,
    FreecadStatus, HelpTopic, resolve_freecad_binary_with_seams, run_cli_with_probes, usage_text,
    validate_cli_path,
};
use serde_json::{Value, json};

struct MockBackend {
    calls: Mutex<Vec<(String, Value, PathBuf, bool)>>,
}

impl MockBackend {
    fn new() -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
        }
    }

    fn take_calls(&self) -> Vec<(String, Value, PathBuf, bool)> {
        self.calls
            .lock()
            .map(|mut guard| std::mem::take(&mut *guard))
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
            guard.push((
                tool_name.to_owned(),
                arguments.clone(),
                config.workspace_root.clone(),
                config.read_only,
            ));
        }

        if tool_name == "cad_status" {
            return Ok(json!({
                "server": "owo-cad-mcp",
                "version": "0.1.0",
                "read_only": config.read_only,
                "workspace_root": config.workspace_root.display().to_string(),
                "staging_root": "staging",
                "toolchains": {
                    "kicad_cli": { "available": true, "version": "10.0.8" },
                    "mcad_uv": { "available": true, "uv_version": "uv 0.8.0" },
                    "build123d": { "available": true, "version": "0.9.1" },
                    "blender": { "available": true, "version": "Blender 5.2.1" }
                }
            }));
        }

        Ok(json!({
            "tool": tool_name,
            "workspace": config.workspace_root.display().to_string(),
            "read_only": config.read_only,
            "echo": arguments,
        }))
    }
}

fn s(slice: &[&str]) -> Vec<String> {
    slice.iter().map(|item| (*item).to_owned()).collect()
}

fn absent_freecad() -> FreecadStatus {
    FreecadStatus::absent("optional FreeCAD not installed")
}

fn present_freecad() -> FreecadStatus {
    FreecadStatus {
        available: true,
        optional: true,
        path: Some(DEFAULT_MACOS_FREECAD_CMD.to_owned()),
        version: Some("FreeCAD 1.1.4".to_owned()),
        error: None,
    }
}

fn run_mock(
    args: &[&str],
    stdin_bytes: &[u8],
    backend: &MockBackend,
    freecad: fn() -> FreecadStatus,
) -> Result<(i32, String, String), String> {
    let reader = BufReader::new(Cursor::new(stdin_bytes));
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_cli_with_probes(&s(args), reader, &mut out, &mut err, backend, freecad);
    let stdout = String::from_utf8(out).map_err(|e| format!("stdout utf8: {e}"))?;
    let stderr = String::from_utf8(err).map_err(|e| format!("stderr utf8: {e}"))?;
    Ok((code, stdout, stderr))
}

#[test]
fn real_binary_help_and_version_succeed() -> Result<(), String> {
    let bin = env!("CARGO_BIN_EXE_owo-maker");

    let help = Command::new(bin)
        .arg("--help")
        .output()
        .map_err(|e| format!("spawn --help: {e}"))?;
    assert!(help.status.success(), "expected 0 for --help");
    let help_stdout = String::from_utf8_lossy(&help.stdout);
    for expected in [
        "owo-maker",
        "doctor",
        "mcad",
        "ecad",
        "blender",
        "dfm",
        "mcp",
    ] {
        assert!(
            help_stdout.contains(expected),
            "--help missing '{expected}': {help_stdout}"
        );
    }

    let version = Command::new(bin)
        .arg("--version")
        .output()
        .map_err(|e| format!("spawn --version: {e}"))?;
    assert!(version.status.success(), "expected 0 for --version");
    let ver_stdout = String::from_utf8_lossy(&version.stdout);
    assert!(
        ver_stdout.starts_with(BINARY_NAME),
        "unexpected --version output: {ver_stdout}"
    );

    for sub in ["doctor", "mcad", "ecad", "blender", "dfm", "mcp"] {
        let sub_help = Command::new(bin)
            .args([sub, "--help"])
            .output()
            .map_err(|e| format!("spawn {sub} --help: {e}"))?;
        assert!(
            sub_help.status.success(),
            "expected 0 for {sub} --help, stderr={}",
            String::from_utf8_lossy(&sub_help.stderr)
        );
    }

    Ok(())
}

#[test]
fn real_binary_doctor_json_reports_local_only_and_toolchains() -> Result<(), String> {
    let bin = env!("CARGO_BIN_EXE_owo-maker");
    let out = Command::new(bin)
        .args(["doctor", "--json"])
        .output()
        .map_err(|e| format!("spawn doctor --json: {e}"))?;

    assert!(
        out.status.success(),
        "doctor --json failed: status={:?} stderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );

    let parsed: Value =
        serde_json::from_slice(&out.stdout).map_err(|e| format!("invalid doctor JSON: {e}"))?;
    assert_eq!(
        parsed.get("binary").and_then(Value::as_str),
        Some("owo-maker")
    );
    assert_eq!(
        parsed.get("local_only").and_then(Value::as_bool),
        Some(true)
    );

    let toolchains = parsed
        .get("toolchains")
        .and_then(Value::as_object)
        .ok_or("doctor --json missing toolchains object")?;
    for key in ["kicad_cli", "mcad_uv", "build123d", "blender", "freecad"] {
        assert!(
            toolchains.contains_key(key),
            "doctor --json missing toolchain '{key}'"
        );
    }
    assert_eq!(
        toolchains
            .get("freecad")
            .and_then(|v| v.get("optional"))
            .and_then(Value::as_bool),
        Some(true)
    );

    let human = Command::new(bin)
        .arg("doctor")
        .output()
        .map_err(|e| format!("spawn doctor: {e}"))?;
    assert!(human.status.success(), "human doctor failed");
    let human_stdout = String::from_utf8_lossy(&human.stdout);
    assert!(human_stdout.contains("owo-maker v"));
    assert!(human_stdout.contains("freecad"));

    Ok(())
}

#[test]
fn real_binary_rejects_unknown_subcommand_and_forbidden_paths() -> Result<(), String> {
    let bin = env!("CARGO_BIN_EXE_owo-maker");

    let unknown = Command::new(bin)
        .arg("bogus")
        .output()
        .map_err(|e| format!("spawn bogus: {e}"))?;
    assert_eq!(unknown.status.code(), Some(2));

    let tmp_escape = Command::new(bin)
        .args(["doctor", "--workspace", "/tmp/evil"])
        .output()
        .map_err(|e| format!("spawn /tmp escape: {e}"))?;
    assert_eq!(tmp_escape.status.code(), Some(2));

    let dotdot = Command::new(bin)
        .args(["mcad", "inspect", "--step", "../secret.step"])
        .output()
        .map_err(|e| format!("spawn traversal: {e}"))?;
    assert_eq!(dotdot.status.code(), Some(2));

    Ok(())
}

#[test]
fn doctor_human_and_json_render_freecad_optional_and_present() -> Result<(), String> {
    let backend = MockBackend::new();

    let (code, stdout, stderr) = run_mock(&["doctor", "--json"], &[], &backend, present_freecad)?;
    assert_eq!(code, 0, "stderr={stderr}");
    let val: Value = serde_json::from_str(&stdout).map_err(|e| format!("json: {e}"))?;
    assert_eq!(val["binary"], "owo-maker");
    assert_eq!(val["local_only"], true);
    assert_eq!(val["toolchains"]["freecad"]["available"], true);
    assert_eq!(val["toolchains"]["freecad"]["optional"], true);
    assert_eq!(val["toolchains"]["freecad"]["version"], "FreeCAD 1.1.4");

    let (code, human, stderr) = run_mock(&["doctor"], &[], &backend, absent_freecad)?;
    assert_eq!(code, 0, "stderr={stderr}");
    assert!(human.contains("freecad"));
    assert!(human.contains("[OPT   ]"));

    Ok(())
}

#[test]
fn mcad_subcommands_dispatch_expected_tools_and_enforce_read_only() -> Result<(), String> {
    let backend = MockBackend::new();

    let (code, stdout, stderr) = run_mock(
        &[
            "mcad",
            "build",
            "--target",
            "pad",
            "--output-dir",
            "out/pad",
            "--offline",
            "--timeout-secs",
            "120",
        ],
        &[],
        &backend,
        absent_freecad,
    )?;
    assert_eq!(code, 0, "stderr={stderr}");
    let val: Value = serde_json::from_str(&stdout).map_err(|e| format!("json: {e}"))?;
    assert_eq!(val["tool"], "mcad_build");
    assert_eq!(val["echo"]["target"], "pad");
    assert_eq!(val["echo"]["output_dir"], "out/pad");
    assert_eq!(val["echo"]["offline"], true);
    assert_eq!(val["echo"]["timeout_secs"], 120);

    let (code, stdout, _stderr) = run_mock(
        &[
            "mcad",
            "build",
            "--target",
            "terminal",
            "--output-dir",
            "out/term",
            "--read-only",
        ],
        &[],
        &backend,
        absent_freecad,
    )?;
    assert_eq!(code, 1, "expected READ_ONLY_MODE error");
    assert!(stdout.contains("READ_ONLY_MODE"), "stdout={stdout}");

    let (code, stdout, stderr) = run_mock(
        &["mcad", "inspect", "--step", "cad/shell.step"],
        &[],
        &backend,
        absent_freecad,
    )?;
    assert_eq!(code, 0, "stderr={stderr}");
    let val: Value = serde_json::from_str(&stdout).map_err(|e| format!("json: {e}"))?;
    assert_eq!(val["tool"], "mcad_inspect");
    assert_eq!(val["echo"]["step_path"], "cad/shell.step");

    let (code, stdout, stderr) = run_mock(
        &[
            "mcad",
            "clash",
            "--step",
            "cad/base.step",
            "--step",
            "cad/shell.step",
            "--tolerance-mm3",
            "0.001",
        ],
        &[],
        &backend,
        absent_freecad,
    )?;
    assert_eq!(code, 0, "stderr={stderr}");
    let val: Value = serde_json::from_str(&stdout).map_err(|e| format!("json: {e}"))?;
    assert_eq!(val["tool"], "mcad_inspect");
    assert_eq!(
        val["echo"]["clash_step_paths"],
        json!(["cad/base.step", "cad/shell.step"])
    );
    assert_eq!(val["echo"]["tolerance_mm3"], 0.001);

    let (code, _stdout, stderr) = run_mock(
        &["mcad", "clash", "--step", "cad/only-one.step"],
        &[],
        &backend,
        absent_freecad,
    )?;
    assert_eq!(code, 2);
    assert!(stderr.contains("at least two"));

    Ok(())
}

#[test]
fn ecad_subcommands_dispatch_expected_tools() -> Result<(), String> {
    let backend = MockBackend::new();

    let (code, stdout, stderr) = run_mock(
        &["ecad", "inspect", "--target", "pad", "--lint"],
        &[],
        &backend,
        absent_freecad,
    )?;
    assert_eq!(code, 0, "stderr={stderr}");
    let val: Value = serde_json::from_str(&stdout).map_err(|e| format!("json: {e}"))?;
    assert_eq!(val["tool"], "ecad_inspect");
    assert_eq!(val["echo"]["target"], "pad");
    assert_eq!(val["echo"]["run_linter"], true);

    let (code, stdout, stderr) = run_mock(
        &["ecad", "erc", "--target", "pad"],
        &[],
        &backend,
        absent_freecad,
    )?;
    assert_eq!(code, 0, "stderr={stderr}");
    let val: Value = serde_json::from_str(&stdout).map_err(|e| format!("json: {e}"))?;
    assert_eq!(val["tool"], "ecad_test_connections");
    assert_eq!(val["echo"]["run_erc"], true);

    let (code, stdout, _stderr) = run_mock(
        &[
            "ecad",
            "drc",
            "--target",
            "pad",
            "--save-board",
            "--read-only",
        ],
        &[],
        &backend,
        absent_freecad,
    )?;
    assert_eq!(code, 1);
    assert!(stdout.contains("READ_ONLY_MODE"));

    let (code, stdout, stderr) = run_mock(
        &[
            "ecad",
            "export",
            "--pcb",
            "board.kicad_pcb",
            "--output-dir",
            "out/cam",
            "--json",
            r#"{"formats":["gerbers"]}"#,
            "--format",
            "step",
        ],
        &[],
        &backend,
        absent_freecad,
    )?;
    assert_eq!(code, 0, "stderr={stderr}");
    let val: Value = serde_json::from_str(&stdout).map_err(|e| format!("json: {e}"))?;
    assert_eq!(val["tool"], "ecad_export");
    assert_eq!(val["echo"]["formats"], json!(["gerbers", "step"]));

    let (code, stdout, stderr) = run_mock(
        &[
            "ecad",
            "route",
            "--layout",
            "layout.toml",
            "--output-dir",
            "out/routed",
        ],
        &[],
        &backend,
        absent_freecad,
    )?;
    assert_eq!(code, 0, "stderr={stderr}");
    let val: Value = serde_json::from_str(&stdout).map_err(|e| format!("json: {e}"))?;
    assert_eq!(val["tool"], "ecad_route");
    assert_eq!(val["echo"]["layout_toml_path"], "layout.toml");

    Ok(())
}

#[test]
fn blender_dfm_and_mcp_subcommands_dispatch_cleanly() -> Result<(), String> {
    let backend = MockBackend::new();

    let verify_json = r#"{"inputs":[{"name":"shell","path":"cad/shell.step"}]}"#;
    let (code, stdout, stderr) = run_mock(
        &[
            "blender",
            "verify",
            "--json",
            verify_json,
            "--timeout-secs",
            "90",
        ],
        &[],
        &backend,
        absent_freecad,
    )?;
    assert_eq!(code, 0, "stderr={stderr}");
    let val: Value = serde_json::from_str(&stdout).map_err(|e| format!("json: {e}"))?;
    assert_eq!(val["tool"], "blender_verify");
    assert_eq!(val["echo"]["timeout_secs"], 90);

    let render_json = r#"{"inputs":[{"name":"shell","path":"cad/shell.step"}],"glb_export":{"output_path":"out/twin.glb"}}"#;
    let (code, stdout, _stderr) = run_mock(
        &["blender", "render", "--json", render_json, "--read-only"],
        &[],
        &backend,
        absent_freecad,
    )?;
    assert_eq!(code, 1);
    assert!(stdout.contains("READ_ONLY_MODE"));

    let pcbway_json = r#"{"output_dir":"out/pcbway","scope":"pcb_only","release_mode":"prototype","mcad_step_dir":"cad"}"#;
    let (code, stdout, _stderr) = run_mock(
        &["dfm", "pcbway", "--json", pcbway_json, "--read-only"],
        &[],
        &backend,
        absent_freecad,
    )?;
    assert_eq!(code, 1, "expected READ_ONLY_MODE for dfm pcbway");
    assert!(stdout.contains("READ_ONLY_MODE"), "stdout={stdout}");

    let bambu_json = r#"{"output_dir":"out/bambu","mcad_step_dir":"cad"}"#;
    let (code, stdout, _stderr) = run_mock(
        &["dfm", "bambu", "--json", bambu_json, "--read-only"],
        &[],
        &backend,
        absent_freecad,
    )?;
    assert_eq!(code, 1, "expected READ_ONLY_MODE for dfm bambu");
    assert!(stdout.contains("READ_ONLY_MODE"), "stdout={stdout}");

    let (code, _stdout, stderr) = run_mock(
        &[
            "mcad",
            "inspect",
            "--step",
            "cad/shell.step",
            "--timeout-secs",
            "3601",
        ],
        &[],
        &backend,
        absent_freecad,
    )?;
    assert_eq!(code, 2, "timeout above MAX_TIMEOUT_SECS must fail closed");
    assert!(stderr.contains("between 1 and 3600"), "stderr={stderr}");

    let init_req = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\n";
    let (code, stdout, stderr) = run_mock(
        &["mcp", "--read-only"],
        init_req.as_bytes(),
        &backend,
        absent_freecad,
    )?;
    assert_eq!(code, 0, "stderr={stderr}");
    let rpc: Value = serde_json::from_str(stdout.trim()).map_err(|e| format!("rpc json: {e}"))?;
    assert_eq!(rpc["id"], 1);
    assert!(rpc["result"]["serverInfo"]["name"].is_string());

    assert!(!backend.take_calls().is_empty());
    Ok(())
}

#[test]
fn dfm_gates_evaluates_offline_release_gates_toml() -> Result<(), String> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .ok_or("missing workspace root")?;
    let staging_root =
        resolve_staging_root(workspace_root).map_err(|e| format!("resolve_staging_root: {e}"))?;
    let temp = StagedTempDir::create(&staging_root, "owo-maker-cli-gates")
        .map_err(|e| format!("StagedTempDir: {e}"))?;

    let gates_file = temp.path().join("release-gates.toml");
    let toml_body = r#"
schema_version = 1

[[gates]]
id = "gate-1-caliper-freeze"
issue = 22
title = "Caliper freeze"
status = "open"
blocks_production_release = true
hold_banner = "HOLD: Prototype spin only"
"#;
    fs::write(&gates_file, toml_body).map_err(|e| format!("write gates: {e}"))?;

    let backend = MockBackend::new();
    let gates_str = gates_file.to_string_lossy().into_owned();

    let (code, stdout, stderr) = run_mock(
        &[
            "dfm",
            "gates",
            "--gates",
            &gates_str,
            "--mode",
            "prototype",
            "--json",
        ],
        &[],
        &backend,
        absent_freecad,
    )?;
    assert_eq!(code, 0, "stderr={stderr}");
    let val: Value = serde_json::from_str(&stdout).map_err(|e| format!("json: {e}"))?;
    assert_eq!(val["local_only"], true);
    assert_eq!(val["allow_cloud_upload"], false);
    assert_eq!(val["passed"], true);
    assert_eq!(val["open_blocking_count"], 1);

    let (code, stdout, _stderr) = run_mock(
        &[
            "dfm",
            "gates",
            "--gates",
            &gates_str,
            "--mode",
            "production",
            "--json",
        ],
        &[],
        &backend,
        absent_freecad,
    )?;
    assert_eq!(code, 1, "open blocking gate must fail production mode");
    let val: Value = serde_json::from_str(&stdout).map_err(|e| format!("json: {e}"))?;
    assert_eq!(val["passed"], false);

    let missing_gates = temp.path().join("missing-gates.toml");
    let missing_str = missing_gates.to_string_lossy().into_owned();
    let (code, stdout, _stderr) = run_mock(
        &["dfm", "gates", "--gates", &missing_str, "--json"],
        &[],
        &backend,
        absent_freecad,
    )?;
    assert_eq!(code, 1, "missing gates file must exit 1");
    let val: Value = serde_json::from_str(&stdout)
        .map_err(|e| format!("missing gates --json must still emit valid JSON: {e}"))?;
    assert_eq!(val["passed"], false);
    assert!(val["error"].is_string());

    let symlink_dir = temp.path().join("escape_link");
    std::os::unix::fs::symlink("/private/tmp", &symlink_dir)
        .map_err(|e| format!("create symlink: {e}"))?;
    let ws_str = temp.path().to_string_lossy().into_owned();
    let (code, stdout, _stderr) = run_mock(
        &[
            "dfm",
            "gates",
            "--workspace",
            &ws_str,
            "--gates",
            "escape_link/release-gates.toml",
            "--json",
        ],
        &[],
        &backend,
        absent_freecad,
    )?;
    assert_eq!(code, 1, "symlinked intermediate dir to /tmp must fail");
    let val: Value = serde_json::from_str(&stdout).map_err(|e| format!("json: {e}"))?;
    assert_eq!(val["passed"], false);

    Ok(())
}

#[test]
fn path_hygiene_and_freecad_resolution_seams_fail_closed() -> Result<(), String> {
    assert!(validate_cli_path("", "--step").is_err());
    assert!(validate_cli_path("../escape.step", "--step").is_err());
    assert!(validate_cli_path("a/\0b.step", "--step").is_err());
    assert!(validate_cli_path("/tmp/bad.step", "--step").is_err());
    assert!(validate_cli_path("/private/tmp/bad.step", "--step").is_err());
    assert!(validate_cli_path("cad/valid.step", "--step").is_ok());

    let custom_override = resolve_freecad_binary_with_seams(
        |k| {
            if k == ENV_OWO_FREECAD_BIN {
                Some(OsString::from("/opt/custom/freecadcmd"))
            } else {
                None
            }
        },
        |p| p == Path::new("/opt/custom/freecadcmd"),
    )?;
    assert_eq!(custom_override, PathBuf::from("/opt/custom/freecadcmd"));

    let bad_override = resolve_freecad_binary_with_seams(
        |k| {
            if k == ENV_OWO_FREECAD_BIN {
                Some(OsString::from("/opt/missing/freecadcmd"))
            } else {
                None
            }
        },
        |_| false,
    );
    assert!(bad_override.is_err());

    let relative_override = resolve_freecad_binary_with_seams(
        |k| {
            if k == ENV_OWO_FREECAD_BIN {
                Some(OsString::from("freecadcmd"))
            } else {
                None
            }
        },
        |_| true,
    );
    assert!(relative_override.is_err());

    let tmp_override = resolve_freecad_binary_with_seams(
        |k| {
            if k == ENV_OWO_FREECAD_BIN {
                Some(OsString::from("/tmp/freecadcmd"))
            } else {
                None
            }
        },
        |_| true,
    );
    assert!(tmp_override.is_err());

    let bundle_fallback =
        resolve_freecad_binary_with_seams(|_| None, |p| p == Path::new(DEFAULT_MACOS_FREECAD_BIN))?;
    assert_eq!(bundle_fallback, PathBuf::from(DEFAULT_MACOS_FREECAD_BIN));

    let path_fallback = resolve_freecad_binary_with_seams(
        |k| {
            if k == "PATH" {
                Some(OsString::from(".:/tmp:/opt/homebrew/bin:/usr/bin"))
            } else {
                None
            }
        },
        |p| {
            p == Path::new("./freecadcmd")
                || p == Path::new("/tmp/freecadcmd")
                || p == Path::new("/opt/homebrew/bin/freecadcmd")
        },
    )?;
    assert_eq!(path_fallback, PathBuf::from("/opt/homebrew/bin/freecadcmd"));

    assert!(usage_text(HelpTopic::Root).contains("owo-maker"));
    assert!(usage_text(HelpTopic::Serve).contains("control.sock"));
    Ok(())
}

#[test]
fn mcp_cli_exposes_owo_maker_tools_under_policy_and_serve_help_succeeds() -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;

    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .ok_or("missing workspace root")?;
    let staging_root =
        resolve_staging_root(workspace_root).map_err(|e| format!("resolve_staging_root: {e}"))?;
    let temp = StagedTempDir::create(&staging_root, "cli-mcp")
        .map_err(|e| format!("StagedTempDir: {e}"))?;

    let cfg_dir = temp.path().join("cfg");
    fs::create_dir_all(&cfg_dir).map_err(|e| format!("mkdir cfg: {e}"))?;
    fs::set_permissions(&cfg_dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("chmod cfg: {e}"))?;
    let policy_path = cfg_dir.join("mcp-policy.toml");
    fs::write(
        &policy_path,
        "schema_version = 1\ndefault_action = \"off\"\n[services.maker]\nmode = \"read-only\"\n",
    )
    .map_err(|e| format!("write policy: {e}"))?;
    fs::set_permissions(&policy_path, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("chmod policy: {e}"))?;

    let backend = MockBackend::new();
    let policy_str = policy_path.display().to_string();
    let reqs = concat!(
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{}}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"owo_maker_status\",\"arguments\":{}}}\n"
    );
    let (code, stdout, stderr) = run_mock(
        &["mcp", "--policy", &policy_str],
        reqs.as_bytes(),
        &backend,
        absent_freecad,
    )?;
    assert_eq!(code, 0, "stderr={stderr}");
    let lines: Vec<Value> = stdout
        .lines()
        .map(|l| serde_json::from_str(l).map_err(|e| format!("json: {e}")))
        .collect::<Result<_, _>>()?;
    assert_eq!(lines.len(), 2);
    let tools = lines[0]["result"]["tools"]
        .as_array()
        .ok_or("tools array missing")?;
    assert!(!tools.is_empty());
    assert!(tools.iter().all(|t| {
        t["name"]
            .as_str()
            .is_some_and(|n| n.starts_with("owo_maker_"))
    }));
    assert_eq!(lines[1]["result"]["isError"], false);

    let (serve_help_code, serve_help_out, _err) =
        run_mock(&["serve", "--help"], &[], &backend, absent_freecad)?;
    assert_eq!(serve_help_code, 0);
    assert!(serve_help_out.contains("control.sock"));

    let (conflict_code, _out, conflict_err) = run_mock(
        &["mcp", "--socket", "control.sock", "--read-only"],
        &[],
        &backend,
        absent_freecad,
    )?;
    assert_eq!(conflict_code, 2);
    assert!(conflict_err.contains("cannot be combined"));

    Ok(())
}

fn write_dfm_cli_fixture(root: &Path, wall_mm: f64, trace_mm: f64) -> Result<(), String> {
    let gerbers = root.join("gerbers");
    fs::create_dir_all(&gerbers).map_err(|e| format!("mkdir gerbers: {e}"))?;
    fs::write(gerbers.join("board-F_Cu.gtl"), "G04 Top Copper*\nM02*\n")
        .map_err(|e| format!("write gtl: {e}"))?;
    fs::write(gerbers.join("board-F_Mask.gts"), "G04 Top Mask*\nM02*\n")
        .map_err(|e| format!("write gts: {e}"))?;
    fs::write(gerbers.join("board-Edge_Cuts.gm1"), "G04 Outline*\nM02*\n")
        .map_err(|e| format!("write gm1: {e}"))?;
    fs::write(
        gerbers.join("board.drl"),
        "M48\nMETRIC,TZ\nT1C0.3500\n%\nT1\nX10Y10\nM30\n",
    )
    .map_err(|e| format!("write drl: {e}"))?;
    fs::write(
        root.join("enclosure.step"),
        "ISO-10303-21;\nDATA;\n#1 = MANIFOLD_SOLID_BREP('case',#2);\nENDSEC;\nEND-ISO-10303-21;\n",
    )
    .map_err(|e| format!("write step: {e}"))?;
    fs::write(
        root.join("dfm-metrics.json"),
        serde_json::to_string_pretty(&json!({
            "min_wall_thickness_mm": wall_mm,
            "min_trace_width_mm": trace_mm,
            "min_trace_space_mm": trace_mm,
            "min_drill_diameter_mm": 0.35,
            "min_annular_ring_mm": 0.20,
            "min_solder_mask_dam_mm": 0.15
        }))
        .map_err(|e| format!("serialize metrics: {e}"))?,
    )
    .map_err(|e| format!("write dfm-metrics.json: {e}"))?;
    Ok(())
}

#[test]
fn dfm_check_cli_and_mcp_tool_emit_identical_json_across_profiles() -> Result<(), String> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .ok_or("missing workspace root")?;
    let staging_root =
        resolve_staging_root(workspace_root).map_err(|e| format!("resolve_staging_root: {e}"))?;
    let temp =
        StagedTempDir::create(&staging_root, "cli-dfm-check").map_err(|e| format!("temp: {e}"))?;
    let pass_dir = temp.path().join("pass");
    let fail_dir = temp.path().join("fail");
    write_dfm_cli_fixture(&pass_dir, 1.20, 0.20)?;
    write_dfm_cli_fixture(&fail_dir, 0.50, 0.08)?;

    let cfg_dir = temp.path().join("cfg");
    fs::create_dir_all(&cfg_dir).map_err(|e| format!("mkdir cfg: {e}"))?;
    fs::set_permissions(
        &cfg_dir,
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .map_err(|e| format!("chmod cfg: {e}"))?;
    let policy_path = cfg_dir.join("mcp-policy.toml");
    fs::write(
        &policy_path,
        "schema_version = 1\ndefault_action = \"off\"\n[services.maker]\nmode = \"read-only\"\n",
    )
    .map_err(|e| format!("write policy: {e}"))?;
    fs::set_permissions(
        &policy_path,
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )
    .map_err(|e| format!("chmod policy: {e}"))?;

    let backend = MockBackend::new();
    let pass_ws = pass_dir.to_string_lossy().into_owned();
    let fail_ws = fail_dir.to_string_lossy().into_owned();
    let policy_str = policy_path.to_string_lossy().into_owned();
    let valid_cfg = cfg_dir.join("maker.toml");
    fs::write(
        &valid_cfg,
        "schema_version = 1\nlocal_only = true\n[dfm]\nenabled = true\nallow_cloud_upload = false\n",
    )
    .map_err(|e| format!("write maker.toml: {e}"))?;
    fs::set_permissions(
        &valid_cfg,
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )
    .map_err(|e| format!("chmod maker.toml: {e}"))?;
    let valid_cfg_str = valid_cfg.to_string_lossy().into_owned();

    // Verify all 4 profiles pass via CLI --json AND match owo_maker_dfm_check MCP output identically.
    for profile in ["pcbway", "jlcpcb", "oshpark", "generic"] {
        let (code, cli_stdout, stderr) = run_mock(
            &[
                "dfm",
                "check",
                "--profile",
                profile,
                "--workspace",
                &pass_ws,
                "--config",
                &valid_cfg_str,
                "--json",
            ],
            &[],
            &backend,
            absent_freecad,
        )?;
        assert_eq!(code, 0, "profile {profile} stderr={stderr}");
        let cli_json: Value =
            serde_json::from_str(&cli_stdout).map_err(|e| format!("cli json: {e}"))?;
        assert_eq!(cli_json["passed"], true);
        assert_eq!(cli_json["local_only"], true);
        assert_eq!(cli_json["allow_cloud_upload"], false);
        assert_eq!(cli_json["profile"], profile);

        let mcp_req = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{{\"name\":\"owo_maker_dfm_check\",\"arguments\":{{\"profile\":\"{profile}\"}}}}}}\n"
        );
        let (mcp_code, mcp_stdout, mcp_err) = run_mock(
            &[
                "mcp",
                "--workspace",
                &pass_ws,
                "--policy",
                &policy_str,
                "--config",
                &valid_cfg_str,
            ],
            mcp_req.as_bytes(),
            &backend,
            absent_freecad,
        )?;
        assert_eq!(mcp_code, 0, "mcp stderr={mcp_err}");
        let rpc_resp: Value =
            serde_json::from_str(mcp_stdout.trim()).map_err(|e| format!("mcp json: {e}"))?;
        assert_eq!(rpc_resp["result"]["isError"], false);
        let mcp_text = rpc_resp["result"]["content"][0]["text"]
            .as_str()
            .ok_or("missing mcp text content")?;
        let mcp_json: Value =
            serde_json::from_str(mcp_text).map_err(|e| format!("mcp payload json: {e}"))?;

        assert_eq!(
            cli_json, mcp_json,
            "CLI --json and owo_maker_dfm_check MCP payload must be identical for {profile}"
        );
    }

    // Failing fixture exits 1 in both JSON and human-readable modes.
    let (fail_code, fail_out, _err) = run_mock(
        &[
            "dfm",
            "check",
            "--profile",
            "pcbway",
            "--workspace",
            &fail_ws,
            "--config",
            &valid_cfg_str,
            "--json",
        ],
        &[],
        &backend,
        absent_freecad,
    )?;
    assert_eq!(fail_code, 1);
    let fail_json: Value = serde_json::from_str(&fail_out).map_err(|e| format!("json: {e}"))?;
    assert_eq!(fail_json["passed"], false);

    let (human_code, human_out, _err) = run_mock(
        &[
            "dfm",
            "check",
            "--profile",
            "pcbway",
            "--workspace",
            &fail_ws,
            "--config",
            &valid_cfg_str,
        ],
        &[],
        &backend,
        absent_freecad,
    )?;
    assert_eq!(human_code, 1);
    assert!(human_out.contains("dfm check [FAIL]"));
    assert!(human_out.contains("min_wall_thickness"));

    // Missing or unknown --profile returns exit code 2.
    let (missing_prof_code, _out, _err) =
        run_mock(&["dfm", "check"], &[], &backend, absent_freecad)?;
    assert_eq!(missing_prof_code, 2);

    let (bad_prof_code, _out, _err) = run_mock(
        &["dfm", "check", "--profile", "fusion360"],
        &[],
        &backend,
        absent_freecad,
    )?;
    assert_eq!(bad_prof_code, 2);

    // Explicit maker.toml with dfm.enabled = false fails closed with exit 1.
    let disabled_cfg = cfg_dir.join("disabled-maker.toml");
    fs::write(
        &disabled_cfg,
        "schema_version = 1\nlocal_only = true\n[dfm]\nenabled = false\nallow_cloud_upload = false\n",
    )
    .map_err(|e| format!("write disabled cfg: {e}"))?;
    fs::set_permissions(
        &disabled_cfg,
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )
    .map_err(|e| format!("chmod disabled cfg: {e}"))?;
    let disabled_cfg_str = disabled_cfg.to_string_lossy().into_owned();
    let (disabled_code, disabled_out, _err) = run_mock(
        &[
            "dfm",
            "check",
            "--profile",
            "pcbway",
            "--workspace",
            &pass_ws,
            "--config",
            &disabled_cfg_str,
            "--json",
        ],
        &[],
        &backend,
        absent_freecad,
    )?;
    assert_eq!(disabled_code, 1);
    let disabled_json: Value =
        serde_json::from_str(&disabled_out).map_err(|e| format!("json: {e}"))?;
    assert_eq!(disabled_json["passed"], false);

    Ok(())
}

#[test]
fn serve_parses_launchd_idle_timeout_and_owod_socket_flags() -> Result<(), String> {
    let args = vec!["serve".to_owned(), "--launchd".to_owned()];
    match owo_maker_cli::parse_cli_args(&args)? {
        owo_maker_cli::CliCommand::Serve {
            launchd,
            idle_timeout_secs,
            owod_socket_path,
            ..
        } => {
            assert!(launchd);
            assert_eq!(idle_timeout_secs, Some(120));
            assert!(owod_socket_path.is_none());
        }
        other => return Err(format!("expected CliCommand::Serve, got {other:?}")),
    }

    let custom = vec![
        "serve".to_owned(),
        "--launchd".to_owned(),
        "--idle-timeout-secs".to_owned(),
        "45".to_owned(),
        "--owod-socket".to_owned(),
        "/var/owo-example/owod.sock".to_owned(),
    ];
    match owo_maker_cli::parse_cli_args(&custom)? {
        owo_maker_cli::CliCommand::Serve {
            launchd,
            idle_timeout_secs,
            owod_socket_path,
            ..
        } => {
            assert!(launchd);
            assert_eq!(idle_timeout_secs, Some(45));
            assert_eq!(
                owod_socket_path.as_deref(),
                Some(Path::new("/var/owo-example/owod.sock"))
            );
        }
        other => return Err(format!("expected CliCommand::Serve, got {other:?}")),
    }

    // --launchd + --socket must fail closed.
    let conflict = vec![
        "serve".to_owned(),
        "--launchd".to_owned(),
        "--socket".to_owned(),
        "/var/owo-example/control.sock".to_owned(),
    ];
    assert!(owo_maker_cli::parse_cli_args(&conflict).is_err());

    // --idle-timeout-secs 0 must fail closed.
    let zero_idle = vec![
        "serve".to_owned(),
        "--idle-timeout-secs".to_owned(),
        "0".to_owned(),
    ];
    assert!(owo_maker_cli::parse_cli_args(&zero_idle).is_err());
    Ok(())
}

#[test]
fn launchd_plist_template_matches_ticket_23_contract() -> Result<(), String> {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let plist_path = manifest_dir
        .join("..")
        .join("..")
        .join("packaging")
        .join("launchd")
        .join("dev.constdecimalserrno.owo-maker.plist");
    let raw = fs::read_to_string(&plist_path)
        .map_err(|e| format!("read {}: {e}", plist_path.display()))?;
    for required in [
        "dev.constdecimalserrno.owo-maker",
        "__OWO_MAKER_BIN__",
        "__CONTROL_SOCK_PATH__",
        "OwoMakerControlSocket",
        "<integer>384</integer>",
        "--launchd",
        "--idle-timeout-secs",
        "120",
        "<key>KeepAlive</key>",
        "<false/>",
        "<key>RunAtLoad</key>",
        "<key>ProcessType</key>",
        "<string>Standard</string>",
        "<key>ExitTimeOut</key>",
        "<integer>5</integer>",
        "<key>ThrottleInterval</key>",
        "<integer>1</integer>",
    ] {
        assert!(
            raw.contains(required),
            "launchd plist missing required entry: {required}"
        );
    }
    Ok(())
}

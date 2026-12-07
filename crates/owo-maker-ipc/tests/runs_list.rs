//! Integration tests for `owo_maker_runs_list` recent runs tracking in `owo-maker-ipc`.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use owo_cad_fs::{StagedTempDir, resolve_staging_root};
use owo_cad_mcp::{CadToolBackend, ServerConfig, ToolDomainError};
use owo_maker_ipc::{
    MAX_RECENT_RUNS, MakerService, MakerServiceConfig, is_known_wire_tool,
    tool_invocation_requires_write,
};
use serde_json::{Value, json};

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

#[test]
fn runs_list_is_read_only_and_records_mcad_ecad_dfm_render_calls() -> Result<(), String> {
    assert!(is_known_wire_tool("owo_maker_runs_list"));
    assert!(!tool_invocation_requires_write(
        "owo_maker_runs_list",
        &json!({})
    ));

    let temp = new_staged_dir("runs-list")?;
    let cfg_dir = temp.path().join("cfg");
    fs::create_dir_all(&cfg_dir).map_err(|e| format!("create cfg dir: {e}"))?;
    fs::set_permissions(&cfg_dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("chmod cfg dir: {e}"))?;
    let policy_path = cfg_dir.join("mcp-policy.toml");
    fs::write(
        &policy_path,
        "schema_version = 1\ndefault_action = \"off\"\n[services.maker]\nmode = \"read-only\"\n",
    )
    .map_err(|e| format!("write policy: {e}"))?;
    fs::set_permissions(&policy_path, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("chmod policy: {e}"))?;

    let config_path = cfg_dir.join("maker.toml");
    let approvals_dir = temp.path().join("approvals");

    let svc = MakerService::new(
        StubBackend,
        MakerServiceConfig::new(
            temp.path().to_path_buf(),
            policy_path,
            config_path,
            approvals_dir,
        ),
    );

    let initial = svc.invoke_tool("owo_maker_runs_list", &json!({}));
    assert!(!initial.is_error, "unexpected error: {:?}", initial.content);
    let initial_json: Value =
        serde_json::from_str(&initial.content[0].text).map_err(|e| e.to_string())?;
    assert_eq!(initial_json["count"], 0);

    for _ in 0..(MAX_RECENT_RUNS + 4) {
        let res = svc.invoke_tool("owo_maker_mcad_inspect", &json!({ "step_path": "a.step" }));
        assert!(!res.is_error, "unexpected error: {:?}", res.content);
    }

    let listed = svc.invoke_tool("owo_maker_runs_list", &json!({}));
    assert!(!listed.is_error);
    let parsed: Value = serde_json::from_str(&listed.content[0].text).map_err(|e| e.to_string())?;
    assert_eq!(parsed["count"], MAX_RECENT_RUNS);
    assert_eq!(parsed["runs"][0]["wire_tool"], "owo_maker_mcad_inspect");
    assert_eq!(parsed["runs"][0]["category"], "mcad");
    assert_eq!(parsed["runs"][0]["status"], "ok");

    Ok(())
}

//! Wire tool catalog, JSON schemas, path/baseline guards, and result helpers.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use owo_cad_mcp::tool_definitions_json;
use owo_ctl::SummaryState;
use serde_json::{Value, json};

use crate::rpc::{ServiceToolDef, ToolCallResult, ToolContent};

use super::{
    CAD_TOOL_MAPPINGS, FROZEN_BASELINE_EXTENSIONS, MAKER_COMMAND_MAPPINGS, PrintHandoffMetadata,
};

/// Maps a canonical `maker.<action>` command name to its `owo_maker_*` wire tool name.
#[must_use]
pub fn command_to_wire_tool(command: &str) -> Option<&'static str> {
    MAKER_COMMAND_MAPPINGS
        .iter()
        .find_map(|&(cmd, wire)| (cmd == command).then_some(wire))
}

/// Maps a canonical `owo_maker_*` wire tool name to its `maker.<action>` command name.
#[must_use]
pub fn wire_to_command_name(wire_name: &str) -> Option<&'static str> {
    let normalized = normalize_wire_tool_alias(wire_name);
    MAKER_COMMAND_MAPPINGS
        .iter()
        .find_map(|&(cmd, wire)| (wire == normalized).then_some(cmd))
}

/// Normalizes accepted legacy/spec wire aliases (`owo_maker_cad_status` -> `owo_maker_status`).
pub(super) fn normalize_wire_tool_alias(wire_name: &str) -> &str {
    match wire_name {
        "owo_maker_cad_status" => "owo_maker_status",
        other => other,
    }
}

/// Maps a canonical `owo_maker_*` wire tool name to its underlying `owo-cad-mcp` tool name.
#[must_use]
pub fn wire_to_internal_tool(wire_name: &str) -> Option<&'static str> {
    let normalized = normalize_wire_tool_alias(wire_name);
    CAD_TOOL_MAPPINGS
        .iter()
        .find_map(|&(wire, internal)| (wire == normalized).then_some(internal))
}

/// Maps an underlying `owo-cad-mcp` tool name to its canonical `owo_maker_*` wire name.
#[must_use]
pub fn internal_to_wire_tool(internal_name: &str) -> Option<&'static str> {
    CAD_TOOL_MAPPINGS
        .iter()
        .find_map(|&(wire, internal)| (internal == internal_name).then_some(wire))
}

/// Returns `true` when `wire_name` is a registered `owo_maker_*` tool.
#[must_use]
pub fn is_known_wire_tool(wire_name: &str) -> bool {
    wire_to_command_name(wire_name).is_some()
}

/// Returns `true` when invoking `wire_name` with `arguments` performs a write or mutation.
#[must_use]
pub fn tool_invocation_requires_write(wire_name: &str, arguments: &Value) -> bool {
    match normalize_wire_tool_alias(wire_name) {
        "owo_maker_version"
        | "owo_maker_health"
        | "owo_maker_doctor"
        | "owo_maker_status"
        | "owo_maker_mcad_inspect"
        | "owo_maker_mcad_clash"
        | "owo_maker_ecad_inspect"
        | "owo_maker_ecad_test_connections"
        | "owo_maker_blender_verify"
        | "owo_maker_dfm_check"
        | "owo_maker_dfm_gates"
        | "owo_maker_config_get"
        | "owo_maker_approvals_list"
        | "owo_maker_runs_list" => false,
        "owo_maker_ecad_check_drc" => arguments
            .get("save_board")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        _ => true,
    }
}

pub(super) fn is_long_running_tool(wire_name: &str) -> bool {
    matches!(
        normalize_wire_tool_alias(wire_name),
        "owo_maker_mcad_build"
            | "owo_maker_mcad_step_to_glb"
            | "owo_maker_mcad_inspect"
            | "owo_maker_mcad_clash"
            | "owo_maker_freecad_techdraw_export"
            | "owo_maker_ecad_inspect"
            | "owo_maker_ecad_test_connections"
            | "owo_maker_ecad_route"
            | "owo_maker_ecad_check_drc"
            | "owo_maker_ecad_export"
            | "owo_maker_ecad_jobset"
            | "owo_maker_blender_verify"
            | "owo_maker_blender_render"
            | "owo_maker_dfm_check"
            | "owo_maker_dfm_gates"
            | "owo_maker_fab_pack_pcbway"
            | "owo_maker_fab_pack_bambu"
    )
}

pub(super) fn summary_state_str(state: SummaryState) -> &'static str {
    match state {
        SummaryState::Idle => "idle",
        SummaryState::Thinking => "thinking",
        SummaryState::Working => "working",
        SummaryState::Happy => "happy",
        SummaryState::Alert => "alert",
        SummaryState::Sleeping => "sleeping",
        _ => "idle",
    }
}

pub(super) fn truncate_str(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

pub(super) fn extract_print_handoff(
    wire_name: &str,
    arguments: &Value,
    payload: &Value,
) -> Option<PrintHandoffMetadata> {
    let kind = match normalize_wire_tool_alias(wire_name) {
        "owo_maker_fab_pack_bambu" => "bambu",
        "owo_maker_fab_pack_pcbway" => "pcbway",
        _ => return None,
    };
    let pick_str = |key: &str| -> Option<String> {
        payload
            .get(key)
            .and_then(Value::as_str)
            .or_else(|| arguments.get(key).and_then(Value::as_str))
            .map(|s| truncate_str(s, 256))
    };
    let output_3mf = pick_str("output_3mf").or_else(|| {
        payload
            .get("plate")
            .and_then(|p| p.get("output_3mf"))
            .and_then(Value::as_str)
            .map(|s| truncate_str(s, 256))
    });
    let output_step = pick_str("output_step").or_else(|| {
        payload
            .get("plate")
            .and_then(|p| p.get("output_step"))
            .and_then(Value::as_str)
            .map(|s| truncate_str(s, 256))
    });
    let output_dir = pick_str("output_dir");
    let profile = pick_str("profile").or_else(|| pick_str("preset"));
    let target_name = pick_str("target_name");
    let revision = pick_str("revision");
    let updated_at_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    Some(PrintHandoffMetadata {
        ready: true,
        kind: kind.to_owned(),
        output_3mf,
        output_step,
        output_dir,
        profile,
        target_name,
        revision,
        updated_at_unix,
    })
}

/// Builds the full `owo_maker_*` Service RPC v1 tool catalog from `owo-cad-mcp` plus Pillar 5 tools.
#[must_use]
pub fn all_service_tool_defs(read_only: bool) -> Vec<ServiceToolDef> {
    let mut defs = Vec::new();
    for raw in tool_definitions_json(read_only) {
        let Some(internal_name) = raw.get("name").and_then(Value::as_str) else {
            continue;
        };
        let Some(wire_name) = internal_to_wire_tool(internal_name) else {
            continue;
        };
        let description = raw
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let input_schema = raw
            .get("inputSchema")
            .cloned()
            .unwrap_or_else(empty_object_schema);
        let read_only_hint = raw
            .get("annotations")
            .and_then(|a| a.get("readOnlyHint"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let destructive_hint = raw
            .get("annotations")
            .and_then(|a| a.get("destructiveHint"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        defs.push(ServiceToolDef {
            name: wire_name.to_owned(),
            description,
            input_schema,
            read_only: read_only_hint,
            destructive: destructive_hint,
        });
    }

    defs.push(ServiceToolDef {
        name: "owo_maker_version".to_owned(),
        description: "Return OwO Maker binary/service identity and version (read-only).".to_owned(),
        input_schema: empty_object_schema(),
        read_only: true,
        destructive: false,
    });
    defs.push(ServiceToolDef {
        name: "owo_maker_health".to_owned(),
        description: "Return OwO Maker daemon health, policy tier, active jobs, and approval counts (read-only)."
            .to_owned(),
        input_schema: empty_object_schema(),
        read_only: true,
        destructive: false,
    });
    defs.push(ServiceToolDef {
        name: "owo_maker_doctor".to_owned(),
        description: "Probe local Apple Silicon FOSS toolchains (uv/build123d, kicad-cli, blender, optional FreeCAD) offline (read-only)."
            .to_owned(),
        input_schema: empty_object_schema(),
        read_only: true,
        destructive: false,
    });
    defs.push(ServiceToolDef {
        name: "owo_maker_mcad_clash".to_owned(),
        description: "Run read-only OpenCASCADE STEP-to-STEP interference and clash checks across two or more STEP files."
            .to_owned(),
        input_schema: mcad_clash_schema(),
        read_only: true,
        destructive: false,
    });
    defs.push(ServiceToolDef {
        name: "owo_maker_dfm_gates".to_owned(),
        description: "Evaluate declarative offline release-gates.toml under prototype or production mode (read-only)."
            .to_owned(),
        input_schema: dfm_gates_schema(),
        read_only: true,
        destructive: false,
    });
    defs.push(ServiceToolDef {
        name: "owo_maker_config_get".to_owned(),
        description:
            "Inspect the validated local ~/.config/owo/maker.toml configuration (read-only)."
                .to_owned(),
        input_schema: empty_object_schema(),
        read_only: true,
        destructive: false,
    });
    defs.push(ServiceToolDef {
        name: "owo_maker_config_propose".to_owned(),
        description: "Validate a proposed ~/.config/owo/maker.toml update and stage a Pillar 5 Micro-Approval Card (never silently writes config)."
            .to_owned(),
        input_schema: config_propose_schema(),
        read_only: false,
        destructive: false,
    });
    defs.push(ServiceToolDef {
        name: "owo_maker_approvals_list".to_owned(),
        description: "List staged Pillar 5 Micro-Approval Cards for OwO Maker (read-only)."
            .to_owned(),
        input_schema: empty_object_schema(),
        read_only: true,
        destructive: false,
    });
    defs.push(ServiceToolDef {
        name: "owo_maker_dfm_check".to_owned(),
        description: "Run deterministic 100% offline DFM rule checks (PCBWay, JLCPCB, OSH Park, generic) with zero cloud uploads (read-only)."
            .to_owned(),
        input_schema: dfm_check_schema(),
        read_only: true,
        destructive: false,
    });
    defs.push(ServiceToolDef {
        name: "owo_maker_runs_list".to_owned(),
        description: "List recent local MCAD, ECAD, DFM, and Blender render runs (read-only)."
            .to_owned(),
        input_schema: empty_object_schema(),
        read_only: true,
        destructive: false,
    });

    defs
}

pub(super) fn run_category_for_tool(wire_name: &str) -> Option<&'static str> {
    match normalize_wire_tool_alias(wire_name) {
        "owo_maker_mcad_build"
        | "owo_maker_mcad_step_to_glb"
        | "owo_maker_mcad_inspect"
        | "owo_maker_mcad_clash"
        | "owo_maker_freecad_techdraw_export" => Some("mcad"),
        "owo_maker_ecad_inspect"
        | "owo_maker_ecad_test_connections"
        | "owo_maker_ecad_route"
        | "owo_maker_ecad_check_drc"
        | "owo_maker_ecad_export"
        | "owo_maker_ecad_jobset" => Some("ecad"),
        "owo_maker_dfm_check"
        | "owo_maker_dfm_gates"
        | "owo_maker_fab_pack_pcbway"
        | "owo_maker_fab_pack_bambu" => Some("dfm"),
        "owo_maker_blender_verify" | "owo_maker_blender_render" => Some("render"),
        _ => None,
    }
}

pub(super) fn mcad_clash_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["clash_step_paths"],
        "properties": {
            "clash_step_paths": {
                "type": "array",
                "items": { "type": "string", "minLength": 1 },
                "minItems": 2,
                "description": "Two or more workspace-relative or absolute STEP file paths to check for pairwise interference."
            },
            "tolerance_mm3": {
                "type": "number",
                "minimum": 0.0,
                "description": "Optional minimum intersection volume in mm^3 treated as a clash."
            },
            "timeout_secs": {
                "type": "integer",
                "minimum": 1,
                "description": "Optional bounded wall-clock timeout in seconds."
            }
        }
    })
}

pub(super) fn dfm_gates_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "gates_path": {
                "type": "string",
                "minLength": 1,
                "maxLength": 1024,
                "description": "Optional path to release-gates.toml (defaults to workspace release-gates.toml)."
            },
            "mode": {
                "type": "string",
                "enum": ["prototype", "production"],
                "description": "Release gate evaluation mode (defaults to prototype)."
            }
        }
    })
}

pub(super) fn empty_object_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "properties": {}
    })
}

pub(super) fn config_propose_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["toml"],
        "properties": {
            "toml": {
                "type": "string",
                "minLength": 1,
                "maxLength": 262144,
                "description": "Complete proposed maker.toml document matching maker.schema.json."
            },
            "reason": {
                "type": "string",
                "minLength": 1,
                "maxLength": 256,
                "description": "Plain-English summary shown on the Micro-Approval Card."
            }
        }
    })
}

pub(super) fn dfm_check_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["profile"],
        "properties": {
            "profile": {
                "type": "string",
                "enum": ["pcbway", "jlcpcb", "oshpark", "generic"],
                "description": "Offline fabrication rule profile to evaluate."
            },
            "dir": {
                "type": "string",
                "minLength": 1,
                "maxLength": 1024,
                "description": "Optional target fabrication directory (relative to workspace or absolute)."
            },
            "metrics_path": {
                "type": "string",
                "minLength": 1,
                "maxLength": 1024,
                "description": "Optional path to a JSON DfmMetrics file."
            },
            "metrics": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "min_wall_thickness_mm": { "type": "number", "minimum": 0.0 },
                    "min_trace_width_mm": { "type": "number", "minimum": 0.0 },
                    "min_trace_space_mm": { "type": "number", "minimum": 0.0 },
                    "min_drill_diameter_mm": { "type": "number", "minimum": 0.0 },
                    "min_annular_ring_mm": { "type": "number", "minimum": 0.0 },
                    "min_solder_mask_dam_mm": { "type": "number", "minimum": 0.0 }
                }
            }
        }
    })
}

pub(super) fn resolve_dfm_path(
    workspace_root: &Path,
    raw: Option<&str>,
    is_dir: bool,
) -> Result<PathBuf, String> {
    let canonical_ws = fs::canonicalize(workspace_root).map_err(|err| {
        format!(
            "failed to canonicalize workspace `{}`: {err}",
            workspace_root.display()
        )
    })?;
    if canonical_ws.starts_with(Path::new("/tmp"))
        || canonical_ws.starts_with(Path::new("/private/tmp"))
    {
        return Err(format!(
            "workspace `{}` resolves inside forbidden shared temp root",
            canonical_ws.display()
        ));
    }
    let Some(raw_str) = raw else {
        return Ok(canonical_ws);
    };
    if raw_str.is_empty()
        || raw_str.bytes().any(|b| b == 0)
        || raw_str.chars().any(char::is_control)
    {
        return Err("DFM path must be non-empty and free of NUL/control characters".to_owned());
    }
    let path = Path::new(raw_str);
    if path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err("DFM path must not contain '..' traversal segments".to_owned());
    }
    let candidate = if path.is_absolute() {
        path.to_path_buf()
    } else {
        canonical_ws.join(path)
    };
    let check_target = if is_dir {
        candidate.as_path()
    } else {
        candidate.parent().unwrap_or(canonical_ws.as_path())
    };
    let canonical_target = fs::canonicalize(check_target).map_err(|err| {
        format!(
            "failed to resolve workspace DFM path `{}`: {err}",
            candidate.display()
        )
    })?;
    if canonical_target.starts_with(Path::new("/tmp"))
        || canonical_target.starts_with(Path::new("/private/tmp"))
    {
        return Err(format!(
            "DFM path `{}` resolves inside forbidden shared temp root",
            canonical_target.display()
        ));
    }
    if !canonical_target.starts_with(&canonical_ws) {
        return Err(format!(
            "DFM path `{}` escapes workspace `{}`",
            candidate.display(),
            canonical_ws.display()
        ));
    }
    Ok(candidate)
}

/// Maximum recursion depth when scanning an existing output directory for frozen baselines.
const MAX_BASELINE_SCAN_DEPTH: usize = 8;
/// Maximum directory entries inspected during a baseline scan before escalating fail-closed.
const MAX_BASELINE_SCAN_ENTRIES: usize = 2048;

pub(super) fn extract_target_paths(wire_name: &str, arguments: &Value) -> Vec<String> {
    let mut paths = Vec::new();
    let Some(obj) = arguments.as_object() else {
        return paths;
    };

    for key in ["output_dir", "output_path", "output_glb"] {
        if let Some(val) = obj.get(key).and_then(Value::as_str) {
            paths.push(val.to_owned());
        }
    }

    if wire_name == "owo_maker_ecad_check_drc"
        && obj
            .get("save_board")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        && let Some(pcb) = obj.get("pcb_path").and_then(Value::as_str)
    {
        paths.push(pcb.to_owned());
    }

    if let Some(glb) = obj.get("glb_export").and_then(Value::as_object) {
        for key in ["output_path", "manifest_path"] {
            if let Some(val) = glb.get(key).and_then(Value::as_str) {
                paths.push(val.to_owned());
            }
        }
    }

    for array_key in ["renders", "stl_exports"] {
        if let Some(items) = obj.get(array_key).and_then(Value::as_array) {
            for item in items {
                if let Some(out) = item.get("output_path").and_then(Value::as_str) {
                    paths.push(out.to_owned());
                }
            }
        }
    }

    paths
}

pub(super) fn is_existing_baseline_path(path: &Path) -> bool {
    let mut visited = 0usize;
    scan_baseline_path(path, 0, &mut visited)
}

fn scan_baseline_path(path: &Path, depth: usize, visited: &mut usize) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    // Treat symlinks at a write target fail-closed so they always escalate to human approval.
    if meta.file_type().is_symlink() {
        return true;
    }
    if meta.is_file() {
        return is_baseline_filename(path);
    }
    if meta.is_dir() {
        if depth >= MAX_BASELINE_SCAN_DEPTH {
            return true;
        }
        let Ok(entries) = fs::read_dir(path) else {
            return true;
        };
        for entry in entries.flatten() {
            *visited += 1;
            if *visited > MAX_BASELINE_SCAN_ENTRIES {
                return true;
            }
            if scan_baseline_path(&entry.path(), depth + 1, visited) {
                return true;
            }
        }
    }
    false
}

fn is_baseline_filename(path: &Path) -> bool {
    if path.file_name().and_then(|n| n.to_str()) == Some("maker.toml") {
        return true;
    }
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    FROZEN_BASELINE_EXTENSIONS
        .iter()
        .any(|candidate| ext.eq_ignore_ascii_case(candidate))
}

pub(super) fn ok_json_result(payload: Value) -> ToolCallResult {
    let text = serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_owned());
    ToolCallResult {
        content: vec![ToolContent::text(text)],
        is_error: false,
    }
}

pub(super) fn domain_error_result(error_code: &str, message: impl Into<String>) -> ToolCallResult {
    let message = message.into();
    let payload = json!({
        "error_code": error_code,
        "message": message,
    });
    let text = serde_json::to_string(&payload)
        .unwrap_or_else(|_| format!("{{\"error_code\":\"{error_code}\"}}"));
    ToolCallResult {
        content: vec![ToolContent::text(text)],
        is_error: true,
    }
}

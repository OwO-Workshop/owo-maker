//! `owo-ctl/v1` `AbilityManifest` and JSON Schema builders for `service_id = "maker"`.

use owo_ctl::{AbilityManifest, CommandSpec, EventSpec, RiskTier, SurfaceSpec};
use serde_json::{Map, Value, json};

use crate::service::{MAKER_COMMAND_MAPPINGS, all_service_tool_defs};

/// Builds the complete `owo-ctl/v1` [`AbilityManifest`] for `service_id = "maker"`:
/// all 25 Maker/CAD commands, `maker.run.state` metadata-only event, and 5 `maker` UI surfaces.
#[must_use]
pub fn build_maker_ability_manifest() -> AbilityManifest {
    let tool_defs = all_service_tool_defs(false);
    let mut commands = Vec::with_capacity(MAKER_COMMAND_MAPPINGS.len());

    for &(cmd_name, wire_name) in &MAKER_COMMAND_MAPPINGS {
        let def = tool_defs.iter().find(|d| d.name == wire_name);
        let description = def
            .map(|d| d.description.clone())
            .unwrap_or_else(|| format!("Invoke {cmd_name} on OwO Maker."));
        let input_schema = def
            .and_then(|d| d.input_schema.as_object().cloned())
            .unwrap_or_else(default_object_schema_map);
        let (risk_tier, requires_approval) = command_risk_and_approval(cmd_name);
        commands.push(CommandSpec {
            name: cmd_name.to_owned(),
            description,
            input_schema: ensure_draft_2020_12_schema(input_schema),
            output_schema: command_output_schema(cmd_name),
            risk_tier,
            requires_approval,
            async_job: false,
            idempotent: false,
            deprecated: false,
            since_version: None,
        });
    }

    let events = vec![EventSpec {
        topic: "maker.run.state".to_owned(),
        description:
            "Metadata-only CAD/ECAD/Blender/DFM run state transition (<= 4 KiB, zero CAD blobs)."
                .to_owned(),
        payload_schema: Some(run_state_event_schema()),
    }];

    let surfaces = vec![
        SurfaceSpec {
            surface: "maker".to_owned(),
            path: None,
            title: "OwO Maker".to_owned(),
            description: "Local Apple Silicon MCAD, ECAD, Blender, and offline DFM workbench."
                .to_owned(),
            route_params: Vec::new(),
        },
        SurfaceSpec {
            surface: "maker".to_owned(),
            path: Some("health".to_owned()),
            title: "Toolchain Health".to_owned(),
            description: "Offline toolchain doctor status and daemon readiness.".to_owned(),
            route_params: Vec::new(),
        },
        SurfaceSpec {
            surface: "maker".to_owned(),
            path: Some("runs".to_owned()),
            title: "Recent Runs".to_owned(),
            description: "Recent local MCAD, ECAD, DFM, and Blender render runs.".to_owned(),
            route_params: Vec::new(),
        },
        SurfaceSpec {
            surface: "maker".to_owned(),
            path: Some("config".to_owned()),
            title: "Maker Config".to_owned(),
            description: "Validated local ~/.config/owo/maker.toml viewer and proposal staging."
                .to_owned(),
            route_params: Vec::new(),
        },
        SurfaceSpec {
            surface: "maker".to_owned(),
            path: Some("approvals".to_owned()),
            title: "Approvals".to_owned(),
            description: "Pillar 5 Micro-Approval Cards awaiting human 1-click confirmation."
                .to_owned(),
            route_params: Vec::new(),
        },
    ];

    AbilityManifest {
        commands,
        events,
        surfaces,
    }
}

fn command_risk_and_approval(cmd_name: &str) -> (RiskTier, bool) {
    match cmd_name {
        // Read-only by default (save_board = false/omitted); MakerService dynamically enforces
        // write policy and approval staging when save_board = true.
        "maker.ecad_check_drc" => (RiskTier::ReadOnly, false),
        "maker.config_propose"
        | "maker.mcad_build"
        | "maker.mcad_step_to_glb"
        | "maker.freecad_techdraw_export"
        | "maker.ecad_export"
        | "maker.ecad_jobset"
        | "maker.ecad_route"
        | "maker.blender_render"
        | "maker.fab_pack_pcbway"
        | "maker.fab_pack_bambu" => (RiskTier::Write, false),
        _ => (RiskTier::ReadOnly, false),
    }
}

fn ensure_draft_2020_12_schema(mut map: Map<String, Value>) -> Map<String, Value> {
    map.entry("$schema".to_owned()).or_insert_with(|| {
        Value::String("https://json-schema.org/draft/2020-12/schema".to_owned())
    });
    map.entry("type".to_owned())
        .or_insert_with(|| Value::String("object".to_owned()));
    map
}

fn default_object_schema_map() -> Map<String, Value> {
    let mut map = Map::new();
    map.insert(
        "$schema".to_owned(),
        Value::String("https://json-schema.org/draft/2020-12/schema".to_owned()),
    );
    map.insert("type".to_owned(), Value::String("object".to_owned()));
    map.insert("additionalProperties".to_owned(), Value::Bool(false));
    map.insert("properties".to_owned(), Value::Object(Map::new()));
    map
}

fn command_output_schema(cmd_name: &str) -> Map<String, Value> {
    let schema = match cmd_name {
        "maker.version" => json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "required": ["binary", "service", "version", "local_only"],
            "properties": {
                "binary": { "type": "string" },
                "service": { "type": "string" },
                "version": { "type": "string" },
                "local_only": { "type": "boolean" }
            }
        }),
        "maker.health" => json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "required": ["status", "service", "version", "uptime_secs", "details"],
            "properties": {
                "status": { "type": "string" },
                "service": { "type": "string" },
                "version": { "type": "string" },
                "uptime_secs": { "type": "integer", "minimum": 0 },
                "details": { "type": "object" }
            }
        }),
        "maker.doctor" => json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "required": ["binary", "version", "local_only", "toolchains"],
            "properties": {
                "binary": { "type": "string" },
                "version": { "type": "string" },
                "local_only": { "type": "boolean" },
                "toolchains": { "type": "object" }
            }
        }),
        "maker.dfm_gates" => json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "required": ["local_only", "allow_cloud_upload", "gates_path", "mode", "passed"],
            "properties": {
                "local_only": { "type": "boolean" },
                "allow_cloud_upload": { "type": "boolean" },
                "gates_path": { "type": "string" },
                "mode": { "type": "string" },
                "passed": { "type": "boolean" },
                "open_blocking_count": { "type": "integer", "minimum": 0 }
            }
        }),
        "maker.config_get" => json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "required": ["exists", "config_path", "config"],
            "properties": {
                "exists": { "type": "boolean" },
                "config_path": { "type": "string" },
                "config": { "type": "object" }
            }
        }),
        "maker.approvals_list" => json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "required": ["pending_count", "approvals"],
            "properties": {
                "pending_count": { "type": "integer", "minimum": 0 },
                "approvals": { "type": "array" }
            }
        }),
        "maker.runs_list" => json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "required": ["count", "runs"],
            "properties": {
                "count": { "type": "integer", "minimum": 0 },
                "runs": { "type": "array" }
            }
        }),
        _ => json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "additionalProperties": true
        }),
    };
    schema
        .as_object()
        .cloned()
        .unwrap_or_else(default_object_schema_map)
}

fn run_state_event_schema() -> Map<String, Value> {
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "additionalProperties": false,
        "required": ["wire_tool", "command", "category", "state", "summary", "timestamp_unix"],
        "properties": {
            "wire_tool": { "type": "string", "minLength": 1, "maxLength": 64 },
            "command": { "type": "string", "minLength": 1, "maxLength": 64 },
            "category": { "type": "string", "enum": ["mcad", "ecad", "dfm", "render"] },
            "state": { "type": "string", "enum": ["running", "ok", "error", "pending_approval"] },
            "summary": { "type": "string", "maxLength": 512 },
            "timestamp_unix": { "type": "integer", "minimum": 0 }
        }
    })
    .as_object()
    .cloned()
    .unwrap_or_else(default_object_schema_map)
}

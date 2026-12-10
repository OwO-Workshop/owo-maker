//! Single-source-of-truth 15-tool MCP schema registry and recursive `additionalProperties: false` validator.

use serde::Serialize;
use serde_json::{Value, json};

/// Maximum 32-bit unsigned integer bound advertised for pixel/sample schema fields.
const U32_MAX_JSON: u64 = u32::MAX as u64;

/// Mutability policy enforced by `--read-only` across both MCP `tools/call` and CLI `call`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ToolAccessMode {
    /// Pure read-only inspection or verification tool; always allowed in `--read-only`.
    ReadOnly,
    /// Writes files or mutates workspace artifacts; always blocked in `--read-only`.
    Write,
    /// Read-only when `save_board` is omitted or `false`; blocked in `--read-only` when `save_board` is `true`.
    ConditionalDrcSaveBoard,
}

/// MCP tool behavior hints serialized under `annotations` (`openWorldHint` is strictly `false`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ToolAnnotations {
    /// Indicates whether the tool only reads workspace state.
    pub read_only_hint: bool,
    /// Indicates whether the tool may overwrite existing outputs.
    pub destructive_hint: bool,
    /// Indicates whether repeated identical calls converge to identical results.
    pub idempotent_hint: bool,
    /// Strictly `false` for all OwO Maker MCP tools (`ADR-0015` zero-network guarantee).
    pub open_world_hint: bool,
}

impl ToolAnnotations {
    /// Standard annotations for strictly read-only local offline tools.
    const READ_ONLY: Self = Self {
        read_only_hint: true,
        destructive_hint: false,
        idempotent_hint: true,
        open_world_hint: false,
    };

    /// Standard annotations for local offline write tools (non-destructive so control.sock fallback does not strip them).
    const WRITE: Self = Self {
        read_only_hint: false,
        destructive_hint: false,
        idempotent_hint: true,
        open_world_hint: false,
    };

    /// Derives accurate MCP annotations from `access_mode` and whether `--read-only` is active.
    const fn for_mode(access_mode: ToolAccessMode, read_only: bool) -> Self {
        match access_mode {
            ToolAccessMode::ReadOnly => Self::READ_ONLY,
            ToolAccessMode::Write => Self::WRITE,
            ToolAccessMode::ConditionalDrcSaveBoard => {
                if read_only {
                    Self::READ_ONLY
                } else {
                    Self::WRITE
                }
            }
        }
    }
}

/// Registered tool definition shared by MCP `tools/list`, CLI `tools`, and dispatch validation.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct ToolDefinition {
    /// Locked snake_case MCP tool name.
    pub name: &'static str,
    /// Concise plain-English tool summary.
    pub description: &'static str,
    /// Access policy governing `--read-only` mode.
    pub access_mode: ToolAccessMode,
    /// Recursive JSON Schema validating `arguments` with `additionalProperties: false`.
    pub input_schema: Value,
}

impl ToolDefinition {
    /// Returns `true` when this tool is active and callable in `read_only` mode.
    #[must_use]
    pub const fn is_active_in_mode(&self, read_only: bool) -> bool {
        if !read_only {
            return true;
        }
        matches!(
            self.access_mode,
            ToolAccessMode::ReadOnly | ToolAccessMode::ConditionalDrcSaveBoard
        )
    }

    /// Returns `true` when invoking this tool with `arguments` performs a write operation.
    #[must_use]
    pub fn requires_write(&self, arguments: &Value) -> bool {
        match self.access_mode {
            ToolAccessMode::ReadOnly => false,
            ToolAccessMode::Write => true,
            ToolAccessMode::ConditionalDrcSaveBoard => arguments
                .get("save_board")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        }
    }

    /// Serializes this tool definition into the MCP `tools/list` wire shape for the active mode.
    #[must_use]
    pub fn to_mcp_json(&self, read_only: bool) -> Value {
        json!({
            "name": self.name,
            "description": self.description,
            "inputSchema": self.input_schema,
            "annotations": ToolAnnotations::for_mode(self.access_mode, read_only),
        })
    }
}

/// Shared 3-element numeric vector schema (`[x, y, z]`) used by Blender CAD specs.
fn vec3_schema() -> Value {
    json!({
        "type": "array",
        "items": { "type": "number" },
        "minItems": 3,
        "maxItems": 3
    })
}

/// Shared strict JSON Schema for `owo_blender_bridge::CadInputSpec` (intentionally omits
/// `step_converter_cmd` so callers cannot inject arbitrary subprocess commands under `--read-only`).
fn cad_input_spec_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "name": { "type": "string", "minLength": 1 },
            "path": { "type": "string", "minLength": 1 },
            "role": { "type": "string", "minLength": 1 },
            "unit_scale": { "type": "number" },
            "location_mm": vec3_schema(),
            "rotation_deg": vec3_schema(),
            "forward_axis": { "type": "string", "minLength": 1 },
            "up_axis": { "type": "string", "minLength": 1 },
            "preserve_materials": { "type": "boolean" },
            "fallback_color_rgb": vec3_schema()
        },
        "required": ["name", "path"],
        "additionalProperties": false
    })
}

/// Shared strict JSON Schema for `owo_blender_bridge::DatumCheckSpec`.
fn datum_check_spec_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "name": { "type": "string", "minLength": 1 },
            "expected_min_mm": vec3_schema(),
            "expected_max_mm": vec3_schema(),
            "expected_size_mm": vec3_schema(),
            "expected_center_mm": vec3_schema(),
            "tolerance_mm": { "type": "number", "minimum": 0.0 }
        },
        "required": ["name", "tolerance_mm"],
        "additionalProperties": false
    })
}

/// Shared strict JSON Schema for `owo_blender_bridge::CollisionMatrixSpec`.
fn collision_matrix_spec_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "enabled": { "type": "boolean" },
            "intentional_touch_allowlist": {
                "type": "array",
                "items": {
                    "type": "array",
                    "items": { "type": "string", "minLength": 1 },
                    "minItems": 2,
                    "maxItems": 2
                }
            }
        },
        "required": ["enabled"],
        "additionalProperties": false
    })
}

/// Shared strict JSON Schema for `owo_blender_bridge::UsbcPortSweepSpec`.
fn usbc_port_sweep_spec_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "name": { "type": "string", "minLength": 1 },
            "origin_mm": vec3_schema(),
            "axis": vec3_schema(),
            "up_axis": vec3_schema(),
            "width_mm": { "type": "number" },
            "height_mm": { "type": "number" },
            "length_mm": { "type": "number" },
            "ignore_parts": {
                "type": "array",
                "items": { "type": "string", "minLength": 1 }
            }
        },
        "required": ["name", "origin_mm", "axis"],
        "additionalProperties": false
    })
}

/// Shared strict JSON Schema for `owo_blender_bridge::MeshAuditSpec`.
fn mesh_audit_spec_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "enabled": { "type": "boolean" },
            "parts": {
                "type": "array",
                "items": { "type": "string", "minLength": 1 }
            },
            "fdm_min_wall_mm": { "type": "number" },
            "cnc_min_wall_mm": { "type": "number" },
            "overhang_angle_deg": { "type": "number" },
            "require_watertight": { "type": "boolean" }
        },
        "required": ["enabled"],
        "additionalProperties": false
    })
}

/// Shared strict JSON Schema for `owo_blender_bridge::RenderSpec`.
fn render_spec_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "name": { "type": "string", "minLength": 1 },
            "output_path": { "type": "string", "minLength": 1 },
            "camera_location_mm": vec3_schema(),
            "camera_target_mm": vec3_schema(),
            "lens_mm": { "type": "number" },
            "width": { "type": "integer", "minimum": 1, "maximum": U32_MAX_JSON },
            "height": { "type": "integer", "minimum": 1, "maximum": U32_MAX_JSON },
            "samples": { "type": "integer", "minimum": 1, "maximum": U32_MAX_JSON },
            "engine": { "type": "string", "enum": ["CYCLES", "BLENDER_EEVEE"] },
            "use_denoising": { "type": "boolean" },
            "exposure": { "type": "number" }
        },
        "required": [
            "name",
            "output_path",
            "camera_location_mm",
            "camera_target_mm",
            "width",
            "height",
            "samples",
            "engine",
            "use_denoising"
        ],
        "additionalProperties": false
    })
}

/// Shared strict JSON Schema for `owo_blender_bridge::GlbExportSpec`.
fn glb_export_spec_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "output_path": { "type": "string", "minLength": 1 },
            "manifest_path": { "type": "string", "minLength": 1 },
            "parts": {
                "type": "array",
                "items": { "type": "string", "minLength": 1 }
            },
            "assembly_name": { "type": "string", "minLength": 1 }
        },
        "required": ["output_path"],
        "additionalProperties": false
    })
}

/// Shared strict JSON Schema for `owo_blender_bridge::StlExportSpec`.
fn stl_export_spec_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "name": { "type": "string", "minLength": 1 },
            "output_path": { "type": "string", "minLength": 1 },
            "parts": {
                "type": "array",
                "items": { "type": "string", "minLength": 1 }
            },
            "global_scale": { "type": "number" },
            "ascii_format": { "type": "boolean" }
        },
        "required": ["name", "output_path"],
        "additionalProperties": false
    })
}

/// Shared strict JSON Schema for `owo_kicad_compiler::BomRow`.
fn bom_row_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "line_number": { "type": "integer", "minimum": 1 },
            "designators": {
                "type": "array",
                "items": { "type": "string", "minLength": 1 },
                "minItems": 1
            },
            "manufacturer": { "type": "string", "minLength": 1 },
            "mpn": { "type": "string", "minLength": 1 },
            "description": { "type": "string" },
            "package": { "type": "string" },
            "mount_type": {
                "type": "string",
                "enum": ["Smt", "Hybrid", "Tht", "Dnp", "Mechanical", "Fiducial"]
            },
            "supplier": { "type": "string" },
            "supplier_pn": { "type": "string" },
            "dnp": { "type": "boolean" },
            "remarks": { "type": "string" }
        },
        "required": [
            "line_number",
            "designators",
            "manufacturer",
            "mpn",
            "description",
            "package",
            "mount_type",
            "supplier",
            "supplier_pn",
            "dnp",
            "remarks"
        ],
        "additionalProperties": false
    })
}

/// Shared strict JSON Schema for `owo_kicad_compiler::FabNotesSpec`.
fn fab_notes_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "board_title": { "type": "string", "minLength": 1 },
            "revision": { "type": "string", "minLength": 1 },
            "dimensions_mm": { "type": "string", "minLength": 1 },
            "rf_keepout_note": { "type": "string" },
            "hold_banner": { "type": "string" }
        },
        "required": ["board_title", "revision", "dimensions_mm"],
        "additionalProperties": false
    })
}

/// Returns the complete ordered 15-tool registry for `owo-cad-mcp`.
#[must_use]
pub(crate) fn all_tool_definitions() -> Vec<ToolDefinition> {
    vec![
        ToolDefinition {
            name: "cad_status",
            description: "Probe local offline CAD/ECAD/MCAD/Blender/Bambu toolchain health, staging root, and declarative release gates.",
            access_mode: ToolAccessMode::ReadOnly,
            input_schema: json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "ecad_inspect",
            description: "Parse KiCad 10 schematics and/or PCBs (by workspace target or explicit paths) via owo-cad-core and optionally run the OwO 7-Rule schematic and PCB linter.",
            access_mode: ToolAccessMode::ReadOnly,
            input_schema: json!({
                "type": "object",
                "properties": {
                    "target": { "type": "string", "minLength": 1 },
                    "sch_path": { "type": "string", "minLength": 1 },
                    "sch_paths": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1 },
                        "minItems": 1
                    },
                    "pcb_path": { "type": "string", "minLength": 1 },
                    "run_linter": { "type": "boolean" }
                },
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "ecad_test_connections",
            description: "Evaluate declarative connectivity-tests.toml invariants (by workspace target or explicit paths) via owo-cad-core and optionally run headless kicad-cli sch erc.",
            access_mode: ToolAccessMode::ReadOnly,
            input_schema: json!({
                "type": "object",
                "properties": {
                    "target": { "type": "string", "minLength": 1 },
                    "connectivity_tests_path": { "type": "string", "minLength": 1 },
                    "sch_path": { "type": "string", "minLength": 1 },
                    "sch_paths": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1 },
                        "minItems": 1
                    },
                    "pcb_path": { "type": "string", "minLength": 1 },
                    "netlist_path": { "type": "string", "minLength": 1 },
                    "run_erc": { "type": "boolean" }
                },
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "ecad_route",
            description: "Run pure-Rust 3-stage octilinear PCB routing via owo-route and atomically emit layout.lock.json and KiCad 10 project files.",
            access_mode: ToolAccessMode::Write,
            input_schema: json!({
                "type": "object",
                "properties": {
                    "layout_toml_path": { "type": "string", "minLength": 1 },
                    "output_dir": { "type": "string", "minLength": 1 },
                    "existing_lock_path": { "type": "string", "minLength": 1 }
                },
                "required": ["layout_toml_path", "output_dir"],
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "ecad_check_drc",
            description: "Run headless kicad-cli pcb drc (read-only on staged copy when save_board is false; refills and saves board when save_board is true) plus optional OwO 7-Rule lint.",
            access_mode: ToolAccessMode::ConditionalDrcSaveBoard,
            input_schema: json!({
                "type": "object",
                "properties": {
                    "target": { "type": "string", "minLength": 1 },
                    "pcb_path": { "type": "string", "minLength": 1 },
                    "sch_path": { "type": "string", "minLength": 1 },
                    "sch_paths": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1 },
                        "minItems": 1
                    },
                    "save_board": { "type": "boolean" },
                    "run_linter": { "type": "boolean" }
                },
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "ecad_export",
            description: "Refill zones and export deterministic KiCad 10 deliverables (gerbers, step, glb, pdfs, bom, pos, stats, ipcd356, render, pcbway_cam) via owo-kicad-compiler.",
            access_mode: ToolAccessMode::Write,
            input_schema: json!({
                "type": "object",
                "properties": {
                    "pcb_path": { "type": "string", "minLength": 1 },
                    "sch_path": { "type": "string", "minLength": 1 },
                    "output_dir": { "type": "string", "minLength": 1 },
                    "prefix": { "type": "string", "minLength": 1 },
                    "formats": {
                        "type": "array",
                        "items": {
                            "type": "string",
                            "enum": [
                                "gerbers",
                                "step",
                                "glb",
                                "pdfs",
                                "bom",
                                "pos",
                                "stats",
                                "ipcd356",
                                "render",
                                "pcbway_cam"
                            ]
                        },
                        "minItems": 1
                    },
                    "render": {
                        "type": "object",
                        "properties": {
                            "side": { "type": "string", "enum": ["top", "bottom", "left", "right", "front", "back"] },
                            "quality": { "type": "string", "enum": ["basic", "high"] },
                            "width": { "type": "integer", "minimum": 1, "maximum": U32_MAX_JSON },
                            "height": { "type": "integer", "minimum": 1, "maximum": U32_MAX_JSON },
                            "output_filename": { "type": "string", "minLength": 1 }
                        },
                        "additionalProperties": false
                    },
                    "bom_rows": {
                        "type": "array",
                        "items": bom_row_schema()
                    },
                    "fab_notes": fab_notes_schema()
                },
                "required": ["pcb_path", "output_dir", "formats"],
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "ecad_jobset",
            description: "Execute a KiCad 10 .kicad_jobset export pipeline against a .kicad_pro project (by workspace target or explicit paths) via owo-kicad-compiler.",
            access_mode: ToolAccessMode::Write,
            input_schema: json!({
                "type": "object",
                "properties": {
                    "target": { "type": "string", "minLength": 1 },
                    "project_path": { "type": "string", "minLength": 1 },
                    "jobset_path": { "type": "string", "minLength": 1 },
                    "output_name": { "type": "string", "minLength": 1 },
                    "stop_on_error": { "type": "boolean" }
                },
                "anyOf": [
                    { "required": ["target"] },
                    { "required": ["project_path", "jobset_path"] }
                ],
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "mcad_build",
            description: "Build OwO Terminal/Pad or a generic validated build123d Python script into STEP, STL, and 2D CNC PDF artifacts via owo-mcad-bridge.",
            access_mode: ToolAccessMode::Write,
            input_schema: json!({
                "type": "object",
                "properties": {
                    "target": { "type": "string", "enum": ["terminal", "pad"] },
                    "script_path": { "type": "string", "minLength": 1 },
                    "script_args": {
                        "type": "array",
                        "items": { "type": "string" }
                    },
                    "output_dir": { "type": "string", "minLength": 1 },
                    "offline": { "type": "boolean" },
                    "timeout_secs": { "type": "integer", "minimum": 1 }
                },
                "required": ["output_dir"],
                "oneOf": [
                    { "required": ["target"] },
                    { "required": ["script_path"] }
                ],
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "mcad_step_to_glb",
            description: "Convert a millimeter STEP file to a meter-scaled binary glTF 2.0 (.glb) 100% offline via owo-mcad-bridge.",
            access_mode: ToolAccessMode::Write,
            input_schema: json!({
                "type": "object",
                "properties": {
                    "step_path": { "type": "string", "minLength": 1 },
                    "output_glb": { "type": "string", "minLength": 1 },
                    "linear_deflection_mm": { "type": "number", "exclusiveMinimum": 0.0 },
                    "angular_deflection_rad": { "type": "number", "exclusiveMinimum": 0.0 },
                    "timeout_secs": { "type": "integer", "minimum": 1 }
                },
                "required": ["step_path", "output_glb"],
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "freecad_techdraw_export",
            description: "Export a 2D TechDraw engineering drawing (PDF, SVG, or DXF) from a STEP solid using optional local FreeCAD (returns structured FREECAD_UNAVAILABLE when FreeCAD is not installed).",
            access_mode: ToolAccessMode::Write,
            input_schema: json!({
                "type": "object",
                "properties": {
                    "step_path": { "type": "string", "minLength": 1 },
                    "output_path": { "type": "string", "minLength": 1 },
                    "format": { "type": "string", "enum": ["pdf", "svg", "dxf"] },
                    "scale": { "type": "number", "exclusiveMinimum": 0.0 },
                    "projection": { "type": "string", "enum": ["iso", "front", "top", "right", "three_view"] },
                    "title": { "type": "string", "minLength": 1 },
                    "timeout_secs": { "type": "integer", "minimum": 1 }
                },
                "required": ["step_path", "output_path"],
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "mcad_inspect",
            description: "Inspect a STEP B-Rep solid and/or run pairwise OpenCASCADE B-Rep interference checks via owo-mcad-bridge.",
            access_mode: ToolAccessMode::ReadOnly,
            input_schema: json!({
                "type": "object",
                "properties": {
                    "step_path": { "type": "string", "minLength": 1 },
                    "clash_step_paths": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1 },
                        "minItems": 2
                    },
                    "tolerance_mm3": { "type": "number", "minimum": 0.0 },
                    "timeout_secs": { "type": "integer", "minimum": 1 }
                },
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "blender_verify",
            description: "Run read-only headless Blender 5.2 LTS datum checks, BVH collision matrix, USB-C sweeps, and bmesh manifold/wall audits.",
            access_mode: ToolAccessMode::ReadOnly,
            input_schema: json!({
                "type": "object",
                "properties": {
                    "inputs": {
                        "type": "array",
                        "items": cad_input_spec_schema(),
                        "minItems": 1
                    },
                    "datum_checks": {
                        "type": "array",
                        "items": datum_check_spec_schema()
                    },
                    "collision_matrix": collision_matrix_spec_schema(),
                    "usbc_port_sweeps": {
                        "type": "array",
                        "items": usbc_port_sweep_spec_schema()
                    },
                    "mesh_audits": mesh_audit_spec_schema(),
                    "timeout_secs": { "type": "integer", "minimum": 1 }
                },
                "required": ["inputs"],
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "blender_render",
            description: "Run headless Blender 5.2 LTS macro QC PNG renders, OwO Maker GLB Digital Twin export, and mm-scaled STL handoffs.",
            access_mode: ToolAccessMode::Write,
            input_schema: json!({
                "type": "object",
                "properties": {
                    "inputs": {
                        "type": "array",
                        "items": cad_input_spec_schema(),
                        "minItems": 1
                    },
                    "renders": {
                        "type": "array",
                        "items": render_spec_schema()
                    },
                    "glb_export": glb_export_spec_schema(),
                    "stl_exports": {
                        "type": "array",
                        "items": stl_export_spec_schema()
                    },
                    "datum_checks": {
                        "type": "array",
                        "items": datum_check_spec_schema()
                    },
                    "collision_matrix": collision_matrix_spec_schema(),
                    "usbc_port_sweeps": {
                        "type": "array",
                        "items": usbc_port_sweep_spec_schema()
                    },
                    "mesh_audits": mesh_audit_spec_schema(),
                    "timeout_secs": { "type": "integer", "minimum": 1 }
                },
                "required": ["inputs"],
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "fab_pack_pcbway",
            description: "Assemble, gate, sign (SHA-256 manifest), and validate a turnkey PCBWay 01-05 release bundle via owo-fab-pack.",
            access_mode: ToolAccessMode::Write,
            input_schema: json!({
                "type": "object",
                "properties": {
                    "target_name": { "type": "string", "minLength": 1 },
                    "revision": { "type": "string", "minLength": 1 },
                    "output_dir": { "type": "string", "minLength": 1 },
                    "scope": { "type": "string", "enum": ["full", "pcb_only", "mjf_only"] },
                    "release_mode": { "type": "string", "enum": ["prototype", "production"] },
                    "gates_path": { "type": "string", "minLength": 1 },
                    "pcb": {
                        "type": "object",
                        "properties": {
                            "prefix": { "type": "string", "minLength": 1 },
                            "pcb_path": { "type": "string", "minLength": 1 },
                            "sch_path": { "type": "string", "minLength": 1 },
                            "connectivity_tests_path": { "type": "string", "minLength": 1 },
                            "board_preset": { "type": "string", "enum": ["terminal_v3", "pad_v1"] },
                            "fab_notes": fab_notes_schema(),
                            "bom_rows": {
                                "type": "array",
                                "items": bom_row_schema(),
                                "minItems": 1
                            }
                        },
                        "required": [
                            "prefix",
                            "pcb_path",
                            "sch_path",
                            "connectivity_tests_path",
                            "bom_rows"
                        ],
                        "additionalProperties": false
                    },
                    "mcad": {
                        "type": "object",
                        "properties": {
                            "target": { "type": "string", "enum": ["terminal", "pad"] },
                            "include_mjf_prototype": { "type": "boolean" },
                            "prebuilt_mcad_dir": { "type": "string", "minLength": 1 },
                            "mjf_mesh_paths": {
                                "type": "array",
                                "items": { "type": "string", "minLength": 1 }
                            }
                        },
                        "additionalProperties": false
                    }
                },
                "required": ["target_name", "revision", "output_dir", "scope"],
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "fab_pack_bambu",
            description: "Gate with headless Blender mesh/BVH checks, build a Bambu Lab .3mf + .step plate, optionally slice, and emit a SHA-256 manifest via owo-fab-pack.",
            access_mode: ToolAccessMode::Write,
            input_schema: json!({
                "type": "object",
                "properties": {
                    "target_name": { "type": "string", "minLength": 1 },
                    "revision": { "type": "string", "minLength": 1 },
                    "output_dir": { "type": "string", "minLength": 1 },
                    "release_mode": { "type": "string", "enum": ["prototype", "production"] },
                    "gates_path": { "type": "string", "minLength": 1 },
                    "preset": { "type": "string", "enum": ["gate1_coupon_plate"] },
                    "parts": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "step_path": { "type": "string", "minLength": 1 },
                                "name": { "type": "string", "minLength": 1 },
                                "extruder": { "type": "integer", "minimum": 1, "maximum": 4 }
                            },
                            "required": ["step_path", "name", "extruder"],
                            "additionalProperties": false
                        }
                    },
                    "bed": { "type": "string", "enum": ["256x256", "180x180"] },
                    "margin_mm": { "type": "number", "minimum": 4.0 },
                    "plate_name": { "type": "string", "minLength": 1 },
                    "blender_inputs": {
                        "type": "array",
                        "items": cad_input_spec_schema(),
                        "minItems": 1
                    },
                    "min_fdm_wall_mm": { "type": "number", "minimum": 0.0 },
                    "max_overhang_area_mm2": { "type": "number", "minimum": 0.0 },
                    "overhang_angle_deg": { "type": "number", "minimum": 0.0 },
                    "require_watertight": { "type": "boolean" },
                    "disable_slicer": { "type": "boolean" },
                    "timeout_secs": { "type": "integer", "minimum": 1 }
                },
                "required": ["target_name", "revision", "output_dir", "blender_inputs"],
                "additionalProperties": false
            }),
        },
    ]
}

/// Looks up a registered tool by exact name from the single registry.
#[must_use]
pub(crate) fn find_tool_definition(name: &str) -> Option<ToolDefinition> {
    all_tool_definitions()
        .into_iter()
        .find(|def| def.name == name)
}

/// Returns active tool definitions serialized for MCP `tools/list` and CLI `tools --json`.
#[must_use]
pub fn tool_definitions_json(read_only: bool) -> Vec<Value> {
    all_tool_definitions()
        .into_iter()
        .filter(|def| def.is_active_in_mode(read_only))
        .map(|def| def.to_mcp_json(read_only))
        .collect()
}

/// Validates `value` recursively against a JSON Schema subset enforcing strict types, required keys,
/// enum constraints, numeric/length bounds, array items, and recursive `additionalProperties: false`.
pub fn validate_against_schema(value: &Value, schema: &Value) -> Result<(), String> {
    validate_at_path(value, schema, "$")
}

/// Recursive helper reporting exact JSON-path diagnostics on schema validation failures.
fn validate_at_path(value: &Value, schema: &Value, path: &str) -> Result<(), String> {
    let schema_obj = schema
        .as_object()
        .ok_or_else(|| format!("{path}: internal schema must be an object"))?;

    if let Some(expected_type) = schema_obj.get("type").and_then(Value::as_str) {
        validate_type(value, expected_type, path)?;
    }

    if let Some(enum_values) = schema_obj.get("enum").and_then(Value::as_array)
        && !enum_values.contains(value)
    {
        return Err(format!("{path}: value is not in allowed enum set"));
    }

    if let Some(s) = value.as_str()
        && let Some(min_len) = schema_obj.get("minLength").and_then(Value::as_u64)
        && (s.chars().count() as u64) < min_len
    {
        return Err(format!("{path}: string length must be at least {min_len}"));
    }

    if let Some(num) = value.as_f64() {
        if let Some(min) = schema_obj.get("minimum").and_then(Value::as_f64)
            && num < min
        {
            return Err(format!("{path}: number {num} is less than minimum {min}"));
        }
        if let Some(excl_min) = schema_obj.get("exclusiveMinimum").and_then(Value::as_f64)
            && num <= excl_min
        {
            return Err(format!(
                "{path}: number {num} must be strictly greater than {excl_min}"
            ));
        }
        if let Some(max) = schema_obj.get("maximum").and_then(Value::as_f64)
            && num > max
        {
            return Err(format!("{path}: number {num} exceeds maximum {max}"));
        }
    }

    if let Some(obj) = value.as_object() {
        if let Some(required) = schema_obj.get("required").and_then(Value::as_array) {
            for req in required {
                if let Some(req_key) = req.as_str()
                    && !obj.contains_key(req_key)
                {
                    return Err(format!("{path}: missing required property '{req_key}'"));
                }
            }
        }

        let properties = schema_obj.get("properties").and_then(Value::as_object);
        let disallow_additional = schema_obj
            .get("additionalProperties")
            .and_then(Value::as_bool)
            == Some(false);

        for (key, prop_val) in obj {
            let child_path = format!("{path}.{key}");
            if let Some(prop_schema) = properties.and_then(|props| props.get(key)) {
                validate_at_path(prop_val, prop_schema, &child_path)?;
            } else if disallow_additional {
                return Err(format!(
                    "{child_path}: additional property '{key}' is not allowed"
                ));
            }
        }
    }

    if let Some(arr) = value.as_array() {
        if let Some(min_items) = schema_obj.get("minItems").and_then(Value::as_u64)
            && (arr.len() as u64) < min_items
        {
            return Err(format!(
                "{path}: array must contain at least {min_items} item(s)"
            ));
        }
        if let Some(max_items) = schema_obj.get("maxItems").and_then(Value::as_u64)
            && (arr.len() as u64) > max_items
        {
            return Err(format!(
                "{path}: array must contain at most {max_items} item(s)"
            ));
        }
        if let Some(item_schema) = schema_obj.get("items") {
            for (idx, item) in arr.iter().enumerate() {
                let item_path = format!("{path}[{idx}]");
                validate_at_path(item, item_schema, &item_path)?;
            }
        }
    }

    if let Some(any_of) = schema_obj.get("anyOf").and_then(Value::as_array)
        && !any_of
            .iter()
            .any(|branch| validate_at_path(value, branch, path).is_ok())
    {
        return Err(format!(
            "{path}: value does not satisfy any allowed schema branch (anyOf)"
        ));
    }

    if let Some(one_of) = schema_obj.get("oneOf").and_then(Value::as_array) {
        let matches = one_of
            .iter()
            .filter(|branch| validate_at_path(value, branch, path).is_ok())
            .count();
        if matches != 1 {
            return Err(format!(
                "{path}: value must satisfy exactly one schema branch (oneOf), matched {matches}"
            ));
        }
    }

    Ok(())
}

/// Checks JSON value type compatibility against JSON Schema primitive types.
fn validate_type(value: &Value, expected_type: &str, path: &str) -> Result<(), String> {
    let matches = match expected_type {
        "object" => value.is_object(),
        "array" => value.is_array(),
        "string" => value.is_string(),
        "boolean" => value.is_boolean(),
        "integer" => value.is_i64() || value.is_u64(),
        "number" => value.is_number(),
        "null" => value.is_null(),
        _ => false,
    };
    if matches {
        Ok(())
    } else {
        Err(format!("{path}: expected JSON type '{expected_type}'"))
    }
}

//! Typed serde job manifest and verification report schemas for headless Blender execution.

use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{BlenderBridgeError, BlenderBridgeResult};

/// Supported schema version exchanged between `owo-blender-bridge` and `headless_runner.py`.
pub const JOB_SCHEMA_VERSION: &str = "1.0.0";
/// Forbidden shared system temp directories on macOS (`ADR-0002` / `ADR-0015`).
const FORBIDDEN_SYSTEM_TEMP_ROOTS: [&str; 2] = ["/tmp", "/private/tmp"];

/// Supported Blender 5.2 render engine identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RenderEngine {
    /// Physically-based Cycles path tracer with Apple Silicon Metal GPU and OIDN denoising.
    #[serde(rename = "CYCLES")]
    Cycles,
    /// Real-time EEVEE preview engine for rapid visual smoke checks.
    #[serde(rename = "BLENDER_EEVEE")]
    BlenderEevee,
}

/// One CAD mesh or PCB `.glb` input to ingest in the batched headless Blender invocation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CadInputSpec {
    /// Verbose plain-English component identifier unique within the job.
    pub name: String,
    /// Path to a `.glb`, `.gltf`, `.obj`, `.stl`, `.usd`, or `.step` file.
    pub path: PathBuf,
    /// Semantic role tag (e.g., `"enclosure"`, `"pcb"`, `"diffuser"`, `"base"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    /// Unit scale applied to unitless `.obj`/`.stl` inputs (defaults to `0.001` for mm -> m).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unit_scale: Option<f64>,
    /// Optional world translation override in millimeters.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location_mm: Option<[f64; 3]>,
    /// Optional Euler XYZ rotation override in degrees.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rotation_deg: Option<[f64; 3]>,
    /// Optional forward axis override for unitless `.obj`/`.stl` imports (defaults to `"Y"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub forward_axis: Option<String>,
    /// Optional up axis override for unitless `.obj`/`.stl` imports (defaults to `"Z"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub up_axis: Option<String>,
    /// Optional injected offline converter command prefix for `.step`/`.stp` files.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub step_converter_cmd: Option<Vec<String>>,
    /// Whether to preserve imported PBR material slots (e.g., KiCad PCB `.glb` layers).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preserve_materials: Option<bool>,
    /// Fallback linear RGB color applied when an imported mesh has zero materials.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fallback_color_rgb: Option<[f64; 3]>,
}

/// Dimensional datum-drift check evaluated against an imported part's world bounding box.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DatumCheckSpec {
    /// Imported part name to verify.
    pub name: String,
    /// Optional expected minimum world `[x, y, z]` corner in millimeters.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_min_mm: Option<[f64; 3]>,
    /// Optional expected maximum world `[x, y, z]` corner in millimeters.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_max_mm: Option<[f64; 3]>,
    /// Optional expected `[dx, dy, dz]` envelope size in millimeters.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_size_mm: Option<[f64; 3]>,
    /// Optional expected `[cx, cy, cz]` bounding-box center in millimeters.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_center_mm: Option<[f64; 3]>,
    /// Maximum allowable drift per axis in millimeters.
    pub tolerance_mm: f64,
}

/// Configuration for the all-pairs triangulated `BVHTree.FromPolygons` collision & clearance matrix.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollisionMatrixSpec {
    /// Enables or disables the all-pairs BVH matrix stage.
    pub enabled: bool,
    /// Pairs of part names intentionally sharing a flush mechanical contact boundary.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub intentional_touch_allowlist: Vec<[String; 2]>,
}

/// Configuration for a synthetic USB-C overmold plug sweep (`12.5 x 7.0 x 18.0 mm` default).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UsbcPortSweepSpec {
    /// Plain-English port identifier (e.g., `"Terminal_Rear_Upstream_USBC"`).
    pub name: String,
    /// Starting center `[x, y, z]` of the plug sweep in millimeters.
    pub origin_mm: [f64; 3],
    /// Outward insertion/extraction vector `[dx, dy, dz]`.
    pub axis: [f64; 3],
    /// Optional up vector orienting plug height (defaults to `[0, 0, 1]`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub up_axis: Option<[f64; 3]>,
    /// Plug overmold width in millimeters (defaults to `12.5`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub width_mm: Option<f64>,
    /// Plug overmold height in millimeters (defaults to `7.0`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub height_mm: Option<f64>,
    /// Plug sweep length in millimeters (defaults to `18.0`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub length_mm: Option<f64>,
    /// Part names excluded from obstruction checks (e.g., the receptacle housing itself).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ignore_parts: Vec<String>,
}

/// Configuration for `bmesh` manifold, inward-normal wall-thickness, and overhang audits.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MeshAuditSpec {
    /// Enables or disables the mesh quality audit stage.
    pub enabled: bool,
    /// Optional subset of imported part names to audit (defaults to all imported parts).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parts: Option<Vec<String>>,
    /// Minimum wall thickness threshold for FDM/MJF printing in millimeters (default `0.80`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fdm_min_wall_mm: Option<f64>,
    /// Minimum wall thickness threshold for CNC aluminum in millimeters (default `1.35`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cnc_min_wall_mm: Option<f64>,
    /// Downward overhang cutoff angle from vertical in degrees (default `45.0`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub overhang_angle_deg: Option<f64>,
    /// Whether non-watertight meshes fail the top-level `passed` flag (default `true`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub require_watertight: Option<bool>,
}

/// Configuration for one headless macro QC PNG render plate.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RenderSpec {
    /// Human-readable view identifier (e.g., `"Rear_USBC_Macro"`).
    pub name: String,
    /// Destination path for the rendered PNG file.
    pub output_path: PathBuf,
    /// Camera world position `[x, y, z]` in millimeters.
    pub camera_location_mm: [f64; 3],
    /// Camera aim point `[x, y, z]` in millimeters.
    pub camera_target_mm: [f64; 3],
    /// Optional focal length in millimeters (default `50.0`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lens_mm: Option<f64>,
    /// Output width in pixels.
    pub width: u32,
    /// Output height in pixels.
    pub height: u32,
    /// Cycles path-tracing or EEVEE sample count.
    pub samples: u32,
    /// Render engine (`CYCLES` default or `BLENDER_EEVEE`).
    pub engine: RenderEngine,
    /// Whether to enable OpenImageDenoise (OIDN) for Cycles renders.
    pub use_denoising: bool,
    /// Optional AgX exposure offset in EV stops.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exposure: Option<f64>,
}

/// Configuration for OwO Studio `.glb` Digital Twin and `components_manifest.json` export.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GlbExportSpec {
    /// Destination path for the binary `.glb` asset.
    pub output_path: PathBuf,
    /// Optional destination path for `components_manifest.json`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manifest_path: Option<PathBuf>,
    /// Optional subset of imported part names to export (defaults to all imported parts).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parts: Option<Vec<String>>,
    /// Optional assembly label recorded in `components_manifest.json`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assembly_name: Option<String>,
}

/// Configuration for one mm-scaled STL handoff export (`global_scale = 1000.0`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StlExportSpec {
    /// Logical export name recorded in the report.
    pub name: String,
    /// Destination path for the exported `.stl` file.
    pub output_path: PathBuf,
    /// Optional subset of imported part names to include (defaults to all imported parts).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parts: Option<Vec<String>>,
    /// Export unit scale factor (defaults to `1000.0` for Blender meters -> CAD millimeters).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub global_scale: Option<f64>,
    /// Optional ASCII STL toggle (defaults to binary STL).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ascii_format: Option<bool>,
}

/// Top-level batched job request executed in a single headless Blender 5.2 LTS invocation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BlenderJobSpec {
    /// CAD mesh and PCB `.glb` inputs to import.
    pub inputs: Vec<CadInputSpec>,
    /// Dimensional datum-drift checks evaluated against imported bounding boxes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub datum_checks: Vec<DatumCheckSpec>,
    /// Optional all-pairs BVH collision and clearance matrix configuration.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub collision_matrix: Option<CollisionMatrixSpec>,
    /// Synthetic USB-C overmold plug clearance sweeps.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub usbc_port_sweeps: Vec<UsbcPortSweepSpec>,
    /// Optional `bmesh` manifold, wall-thickness, and overhang audit configuration.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mesh_audits: Option<MeshAuditSpec>,
    /// Headless macro QC PNG renders.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub renders: Vec<RenderSpec>,
    /// Optional OwO Studio `.glb` + manifest export.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub glb_export: Option<GlbExportSpec>,
    /// Optional mm-scaled STL handoff exports.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stl_exports: Vec<StlExportSpec>,
}

impl BlenderJobSpec {
    /// Validates all job fields fail-closed before creating staging directories or spawning Blender (`PROG-064`).
    pub fn validate(&self) -> BlenderBridgeResult<()> {
        if self.inputs.is_empty() {
            return Err(invalid("inputs must contain at least one CAD file"));
        }
        let mut seen_names = BTreeSet::new();
        for input in &self.inputs {
            validate_name(&input.name, "CAD input name")?;
            if !seen_names.insert(input.name.as_str()) {
                return Err(invalid(format!(
                    "duplicate CAD input name `{}`",
                    input.name
                )));
            }
            validate_clean_job_path(&input.path, &format!("CAD input `{}` path", input.name))?;
            if let Some(scale) = input.unit_scale {
                validate_positive_f64(scale, &format!("CAD input `{}` unit_scale", input.name))?;
            }
            if let Some(loc) = input.location_mm {
                validate_finite_vec3(loc, &format!("CAD input `{}` location_mm", input.name))?;
            }
            if let Some(rot) = input.rotation_deg {
                validate_finite_vec3(rot, &format!("CAD input `{}` rotation_deg", input.name))?;
            }
            if let Some(rgb) = input.fallback_color_rgb {
                validate_finite_vec3(
                    rgb,
                    &format!("CAD input `{}` fallback_color_rgb", input.name),
                )?;
                if rgb.iter().any(|&c| !(0.0..=1.0).contains(&c)) {
                    return Err(invalid(format!(
                        "CAD input `{}` fallback_color_rgb channels must be in [0.0, 1.0]",
                        input.name
                    )));
                }
            }
            if let Some(cmd) = &input.step_converter_cmd
                && (cmd.is_empty()
                    || cmd
                        .iter()
                        .any(|arg| arg.trim().is_empty() || arg.contains('\0')))
            {
                return Err(invalid(format!(
                    "CAD input `{}` step_converter_cmd must be non-empty NUL-free arguments",
                    input.name
                )));
            }
        }

        for check in &self.datum_checks {
            validate_name(&check.name, "datum check name")?;
            if !check.tolerance_mm.is_finite() || check.tolerance_mm < 0.0 {
                return Err(invalid(format!(
                    "datum check `{}` tolerance_mm must be finite and >= 0",
                    check.name
                )));
            }
            for (field, vec_opt) in [
                ("expected_min_mm", check.expected_min_mm),
                ("expected_max_mm", check.expected_max_mm),
                ("expected_size_mm", check.expected_size_mm),
                ("expected_center_mm", check.expected_center_mm),
            ] {
                if let Some(vec) = vec_opt {
                    validate_finite_vec3(vec, &format!("datum check `{}` {field}", check.name))?;
                }
            }
        }

        if let Some(matrix) = &self.collision_matrix {
            for pair in &matrix.intentional_touch_allowlist {
                validate_name(&pair[0], "collision_matrix allowlist part")?;
                validate_name(&pair[1], "collision_matrix allowlist part")?;
            }
        }

        for sweep in &self.usbc_port_sweeps {
            validate_name(&sweep.name, "USB-C sweep name")?;
            validate_finite_vec3(
                sweep.origin_mm,
                &format!("USB-C sweep `{}` origin_mm", sweep.name),
            )?;
            validate_nonzero_vec3(sweep.axis, &format!("USB-C sweep `{}` axis", sweep.name))?;
            if let Some(up_axis) = sweep.up_axis {
                validate_nonzero_vec3(up_axis, &format!("USB-C sweep `{}` up_axis", sweep.name))?;
            }
            for (field, val_opt) in [
                ("width_mm", sweep.width_mm),
                ("height_mm", sweep.height_mm),
                ("length_mm", sweep.length_mm),
            ] {
                if let Some(val) = val_opt {
                    validate_positive_f64(val, &format!("USB-C sweep `{}` {field}", sweep.name))?;
                }
            }
            for ignored in &sweep.ignore_parts {
                validate_name(ignored, "USB-C sweep ignore_parts entry")?;
            }
        }

        if let Some(audit) = &self.mesh_audits {
            if let Some(parts) = &audit.parts {
                for part in parts {
                    validate_name(part, "mesh_audits parts entry")?;
                }
            }
            if let Some(val) = audit.fdm_min_wall_mm {
                validate_positive_f64(val, "mesh_audits.fdm_min_wall_mm")?;
            }
            if let Some(val) = audit.cnc_min_wall_mm {
                validate_positive_f64(val, "mesh_audits.cnc_min_wall_mm")?;
            }
            if let Some(angle) = audit.overhang_angle_deg
                && (!angle.is_finite() || angle <= 0.0 || angle >= 90.0)
            {
                return Err(invalid(
                    "mesh_audits.overhang_angle_deg must be finite and strictly between 0 and 90",
                ));
            }
        }

        for render in &self.renders {
            validate_name(&render.name, "render name")?;
            validate_clean_job_path(
                &render.output_path,
                &format!("render `{}` output_path", render.name),
            )?;
            validate_finite_vec3(
                render.camera_location_mm,
                &format!("render `{}` camera_location_mm", render.name),
            )?;
            validate_finite_vec3(
                render.camera_target_mm,
                &format!("render `{}` camera_target_mm", render.name),
            )?;
            let delta = [
                render.camera_target_mm[0] - render.camera_location_mm[0],
                render.camera_target_mm[1] - render.camera_location_mm[1],
                render.camera_target_mm[2] - render.camera_location_mm[2],
            ];
            if delta[0] * delta[0] + delta[1] * delta[1] + delta[2] * delta[2] < 1e-12 {
                return Err(invalid(format!(
                    "render `{}` camera_location_mm and camera_target_mm must differ",
                    render.name
                )));
            }
            if let Some(lens) = render.lens_mm {
                validate_positive_f64(lens, &format!("render `{}` lens_mm", render.name))?;
            }
            if let Some(exposure) = render.exposure
                && !exposure.is_finite()
            {
                return Err(invalid(format!(
                    "render `{}` exposure must be finite",
                    render.name
                )));
            }
            if render.width == 0 || render.height == 0 || render.samples == 0 {
                return Err(invalid(format!(
                    "render `{}` width, height, and samples must all be > 0",
                    render.name
                )));
            }
        }

        if let Some(glb) = &self.glb_export {
            validate_clean_job_path(&glb.output_path, "glb_export.output_path")?;
            if let Some(manifest) = &glb.manifest_path {
                validate_clean_job_path(manifest, "glb_export.manifest_path")?;
            }
        }

        for stl in &self.stl_exports {
            validate_name(&stl.name, "STL export name")?;
            validate_clean_job_path(
                &stl.output_path,
                &format!("STL export `{}` output_path", stl.name),
            )?;
            if let Some(scale) = stl.global_scale {
                validate_positive_f64(scale, &format!("STL export `{}` global_scale", stl.name))?;
            }
        }
        Ok(())
    }
}

/// Builds a [`BlenderBridgeError::InvalidJobSpec`] with a plain-English reason.
fn invalid(reason: impl Into<String>) -> BlenderBridgeError {
    BlenderBridgeError::InvalidJobSpec {
        reason: reason.into(),
    }
}

/// Validates that a string identifier is non-empty and free of NUL bytes.
fn validate_name(value: &str, label: &str) -> BlenderBridgeResult<()> {
    if value.trim().is_empty() || value.contains('\0') {
        return Err(invalid(format!(
            "{label} must be non-empty and free of NUL bytes"
        )));
    }
    Ok(())
}

/// Validates that a caller-supplied path is non-empty, free of control bytes, `..` traversal,
/// and macOS shared system temp roots (`/tmp`, `/private/tmp`) per `ADR-0015`.
fn validate_clean_job_path(path: &Path, label: &str) -> BlenderBridgeResult<()> {
    let raw = path.as_os_str().as_encoded_bytes();
    if raw.is_empty() {
        return Err(invalid(format!("{label} must not be empty")));
    }
    if raw.iter().any(|&b| b.is_ascii_control()) {
        return Err(invalid(format!(
            "{label} must not contain NUL or ASCII control bytes"
        )));
    }
    if let Some(utf8) = path.to_str()
        && utf8.chars().any(char::is_control)
    {
        return Err(invalid(format!(
            "{label} must not contain Unicode control characters"
        )));
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(invalid(format!(
            "{label} must not contain `..` traversal components"
        )));
    }
    for forbidden in FORBIDDEN_SYSTEM_TEMP_ROOTS {
        if path.starts_with(Path::new(forbidden)) {
            return Err(invalid(format!(
                "{label} must not target forbidden system temp root `{forbidden}`"
            )));
        }
    }
    Ok(())
}

/// Validates that a scalar float is finite and strictly greater than zero.
fn validate_positive_f64(value: f64, label: &str) -> BlenderBridgeResult<()> {
    if !value.is_finite() || value <= 0.0 {
        return Err(invalid(format!("{label} must be finite and > 0")));
    }
    Ok(())
}

/// Validates that every component of a 3-vector is finite.
fn validate_finite_vec3(vec: [f64; 3], label: &str) -> BlenderBridgeResult<()> {
    if !vec.iter().all(|v| v.is_finite()) {
        return Err(invalid(format!("{label} components must all be finite")));
    }
    Ok(())
}

/// Validates that a 3-vector is finite and has non-zero Euclidean magnitude.
fn validate_nonzero_vec3(vec: [f64; 3], label: &str) -> BlenderBridgeResult<()> {
    validate_finite_vec3(vec, label)?;
    let len_sq = vec[0] * vec[0] + vec[1] * vec[1] + vec[2] * vec[2];
    if !len_sq.is_finite() || len_sq < 1e-12 {
        return Err(invalid(format!("{label} must be non-zero")));
    }
    Ok(())
}

/// Wire manifest serialized to the staged `0o600` `job.json` consumed by `headless_runner.py`.
#[derive(Debug, Serialize)]
pub(crate) struct StagedJobManifest<'a> {
    /// Fixed schema version string (`"1.0.0"`).
    pub schema_version: &'static str,
    /// Staged path inside the `0o700` temp directory where `headless_runner.py` writes `report.json`.
    pub report_path: PathBuf,
    /// Flattened caller job specification fields.
    #[serde(flatten)]
    pub spec: &'a BlenderJobSpec,
}

/// World-space axis-aligned bounding box in millimeters.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BoundingBoxMm {
    /// Minimum `[x, y, z]` corner in millimeters.
    pub min_mm: [f64; 3],
    /// Maximum `[x, y, z]` corner in millimeters.
    pub max_mm: [f64; 3],
    /// Envelope dimensions `[dx, dy, dz]` in millimeters.
    pub size_mm: [f64; 3],
    /// Geometric center `[cx, cy, cz]` in millimeters.
    pub center_mm: [f64; 3],
}

/// Provenance and mesh statistics for one imported CAD part.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ImportedPartReport {
    /// Component identifier from the job spec.
    pub name: String,
    /// Semantic role label.
    pub role: String,
    /// Source file path ingested by Blender.
    pub source_file: String,
    /// Evaluated world vertex count.
    pub vertex_count: usize,
    /// Polygon count before triangulation.
    pub polygon_count: usize,
    /// Triangulated face count used for BVH queries.
    pub triangle_count: usize,
    /// Preserved or fallback Blender material names attached to the mesh.
    pub materials: Vec<String>,
    /// Evaluated world bounding box in millimeters.
    pub bbox_mm: BoundingBoxMm,
}

/// Result of one dimensional datum-drift check.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DatumCheckReport {
    /// Checked part name.
    pub name: String,
    /// Whether maximum per-axis drift stayed within `tolerance_mm`.
    pub passed: bool,
    /// Allowed tolerance in millimeters, if part was found.
    pub tolerance_mm: Option<f64>,
    /// Maximum observed per-axis drift in millimeters.
    pub max_drift_mm: Option<f64>,
    /// Measured world bounding box, if part was found.
    pub actual_bbox_mm: Option<BoundingBoxMm>,
    /// Optional error detail if the referenced part was missing.
    pub error: Option<String>,
}

/// Pairwise BVH collision and minimum clearance measurement.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CollisionPairReport {
    /// First part name in lexicographic order.
    pub part_a: String,
    /// Second part name in lexicographic order.
    pub part_b: String,
    /// `true` when meshes collide or enclose each other without allowlisted flush contact.
    pub colliding: bool,
    /// `true` when surface triangles touch and the pair IS explicitly allowlisted.
    pub allowed_touch: bool,
    /// Count of overlapping triangle pairs reported by `BVHTree.overlap()`.
    pub overlap_triangle_pairs: usize,
    /// Minimum separation distance in millimeters (`0.0` when overlapping/touching/contained).
    pub min_clearance_mm: f64,
}

/// Summary of the all-pairs BVH collision and clearance matrix.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CollisionMatrixReport {
    /// `true` when `collision_count == 0`.
    pub passed: bool,
    /// Total unordered part pairs evaluated.
    pub total_pairs: usize,
    /// Count of disallowed colliding pairs.
    pub collision_count: usize,
    /// Count of allowlisted flush-touch pairs.
    pub allowed_touch_count: usize,
    /// Detailed pairwise results.
    pub pairs: Vec<CollisionPairReport>,
}

/// Result of one synthetic USB-C overmold plug clearance sweep.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UsbcSweepReport {
    /// Sweep identifier from the job spec.
    pub name: String,
    /// `true` when `obstructed_by` is empty.
    pub passed: bool,
    /// Sorted list of part names intersecting the swept plug volume.
    pub obstructed_by: Vec<String>,
    /// Minimum clearance in millimeters from the swept plug to non-ignored parts.
    pub min_clearance_mm: Option<f64>,
    /// World bounding box of the swept plug volume in millimeters.
    pub plug_bbox_mm: BoundingBoxMm,
}

/// Result of `bmesh` manifold, wall-thickness, and overhang inspection for one mesh.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MeshAuditReport {
    /// Audited part name.
    pub name: String,
    /// `true` when zero non-manifold edges/verts, zero non-contiguous edges, and signed volume > 0.
    pub is_watertight: bool,
    /// Count of edges with `not edge.is_manifold`.
    pub non_manifold_edges: usize,
    /// Count of open boundary edges (`edge.is_boundary`).
    pub boundary_edges: usize,
    /// Count of vertices with `not vert.is_manifold`.
    pub non_manifold_verts: usize,
    /// Count of edges with inconsistent adjacent face winding (`not edge.is_contiguous`).
    pub non_contiguous_edges: usize,
    /// Signed closed volume in cubic millimeters (`> 0` for outward-wound solids).
    pub signed_volume_mm3: f64,
    /// Minimum inward-normal BVH raycast wall thickness in millimeters.
    pub min_wall_thickness_mm: Option<f64>,
    /// FDM threshold evaluated in millimeters.
    pub fdm_min_wall_mm: f64,
    /// CNC threshold evaluated in millimeters.
    pub cnc_min_wall_mm: f64,
    /// Whether `min_wall_thickness_mm >= fdm_min_wall_mm`.
    pub passes_fdm_wall_thickness: bool,
    /// Whether `min_wall_thickness_mm >= cnc_min_wall_mm`.
    pub passes_cnc_wall_thickness: bool,
    /// Overhang cutoff angle in degrees.
    pub overhang_angle_deg: f64,
    /// Total downward face area exceeding `overhang_angle_deg` above the build plate in `mm^2`.
    pub overhang_area_mm2: f64,
}

/// Metadata recorded for one rendered macro QC PNG plate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenderReport {
    /// View identifier from the job spec.
    pub name: String,
    /// Written PNG file path.
    pub output_path: String,
    /// Output width in pixels.
    pub width: u32,
    /// Output height in pixels.
    pub height: u32,
    /// Sample count used.
    pub samples: u32,
    /// Render engine identifier used (`CYCLES` or `BLENDER_EEVEE`).
    pub engine_used: String,
    /// Compute device used (`GPU` on Apple Silicon Metal, `CPU` fallback).
    pub compute_device_used: String,
    /// Denoiser used (`OPENIMAGEDENOISE` or `NONE`).
    pub denoiser_used: String,
    /// Written PNG file size in bytes.
    pub file_size_bytes: u64,
}

/// Metadata recorded for an OwO Studio `.glb` and optional manifest export.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GlbExportReport {
    /// Written `.glb` output path.
    pub output_path: String,
    /// Optional written `components_manifest.json` path.
    pub manifest_path: Option<String>,
    /// Number of exported mesh components.
    pub component_count: usize,
    /// Written `.glb` size in bytes.
    pub file_size_bytes: u64,
}

/// Metadata recorded for one mm-scaled STL handoff export.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StlExportReport {
    /// Export identifier from the job spec.
    pub name: String,
    /// Written `.stl` file path.
    pub output_path: String,
    /// Imported part names included in the STL file.
    pub parts: Vec<String>,
    /// Applied `global_scale` multiplier (typically `1000.0`).
    pub global_scale: f64,
    /// Written `.stl` size in bytes.
    pub file_size_bytes: u64,
}

/// Complete machine-readable JSON report emitted atomically by `headless_runner.py`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BlenderJobReport {
    /// Report schema version (`"1.0.0"`).
    pub schema_version: String,
    /// Blender version tuple `[major, minor, patch]`.
    pub blender_version: Vec<u32>,
    /// Human-readable Blender version string.
    pub blender_version_string: String,
    /// Aggregate pass/fail gate across datum checks, collisions, USB-C sweeps, and watertightness.
    pub passed: bool,
    /// Imported CAD part metadata and bounding boxes.
    pub imported_parts: Vec<ImportedPartReport>,
    /// Datum-drift check results.
    pub datum_checks: Vec<DatumCheckReport>,
    /// Optional all-pairs BVH collision and clearance matrix.
    pub collision_matrix: Option<CollisionMatrixReport>,
    /// Synthetic USB-C overmold plug sweep results.
    pub usbc_sweeps: Vec<UsbcSweepReport>,
    /// `bmesh` manifold, wall-thickness, and overhang audits.
    pub mesh_audits: Vec<MeshAuditReport>,
    /// Rendered macro QC PNG metadata.
    pub renders: Vec<RenderReport>,
    /// Optional OwO Studio `.glb` export metadata.
    pub glb_export: Option<GlbExportReport>,
    /// Exported mm-scaled STL handoff metadata.
    pub stl_exports: Vec<StlExportReport>,
}

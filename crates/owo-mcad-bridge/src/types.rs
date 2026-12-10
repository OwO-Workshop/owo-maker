//! Strongly typed request and response schemas for `owo-mcad-bridge`.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// Supported OwO hardware MCAD build targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum McadTarget {
    /// OwO Terminal S1-Audio V3 enclosure and dock coupon MCAD.
    Terminal,
    /// OwO Pad 2x1 companion keypad enclosure and dock coupon MCAD.
    Pad,
}

impl McadTarget {
    /// Returns the CLI argument value expected by `mcad_bridge.py build --target`.
    pub fn as_cli_arg(self) -> &'static str {
        match self {
            Self::Terminal => "terminal",
            Self::Pad => "pad",
        }
    }
}

/// Request to build OwO Terminal or OwO Pad MCAD artifacts into an isolated directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildMcadRequest {
    /// Target hardware assembly to build.
    pub target: McadTarget,
    /// Output directory receiving exported `.step`, `.stl`, `.pdf`, and pack artifacts.
    pub output_dir: PathBuf,
    /// When `true`, runs offline datum/DFM validation and fab-pack generation without B-Rep export.
    pub offline: bool,
}

/// Per-part metadata emitted by `mcad_bridge.py build`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BuildPartRecord {
    /// Canonical OwO part number (for example, `OWO-PAD-SHL-001`).
    pub part_number: String,
    /// Human-readable component name.
    pub name: String,
    /// Estimated real-material mass in grams from OpenCASCADE B-Rep volume.
    pub mass_g: f64,
    /// Exact solid volume in cubic centimeters.
    pub volume_cm3: f64,
    /// Absolute path to the exported STEP file, when generated.
    pub step_path: Option<PathBuf>,
    /// Lowercase SHA-256 hex digest of the STEP file, when generated.
    pub step_sha256: Option<String>,
    /// Absolute path to the exported STL mesh, when generated.
    pub stl_path: Option<PathBuf>,
    /// Lowercase SHA-256 hex digest of the STL file, when generated.
    pub stl_sha256: Option<String>,
    /// Absolute path to the exported 2D CNC engineering drawing PDF, when generated.
    pub pdf_path: Option<PathBuf>,
    /// Lowercase SHA-256 hex digest of the PDF drawing, when generated.
    pub pdf_sha256: Option<String>,
}

/// Metadata for a single exported file produced by `mcad_bridge.py build`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportedFileRecord {
    /// Path relative to the requested build `output_dir`.
    pub relpath: String,
    /// Absolute path on disk.
    pub path: PathBuf,
    /// File size in bytes.
    pub bytes: u64,
    /// Lowercase SHA-256 hex digest of the exported file.
    pub sha256: String,
}

/// Structured report returned by [`crate::build_mcad`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BuildMcadReport {
    /// Build target that was executed (`terminal` or `pad`).
    pub target: McadTarget,
    /// Whether the build ran in `--offline` fab-pack-only mode.
    pub offline: bool,
    /// Resolved output directory containing all generated files.
    pub output_dir: PathBuf,
    /// CAD engine version string reported by the builder.
    pub cad_engine: String,
    /// Number of OpenCASCADE B-Rep interferences detected (must be `0` on valid builds).
    pub interference_count: u64,
    /// Built part summaries with digests and material masses.
    pub parts: Vec<BuildPartRecord>,
    /// Absolute path to the combined assembly STEP file, when generated.
    pub assembly_step_path: Option<PathBuf>,
    /// Lowercase SHA-256 hex digest of the combined assembly STEP file, when generated.
    pub assembly_step_sha256: Option<String>,
    /// Complete inventory of exported files with byte sizes and SHA-256 digests.
    pub exported_files: Vec<ExportedFileRecord>,
}

/// Request to run a generic validated `build123d` Python script into an isolated output directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildMcadScriptRequest {
    /// Path to the `.py` `build123d` script inside the workspace.
    pub script_path: PathBuf,
    /// Output directory receiving exported `.step`, `.stl`, `.pdf`, or other artifacts.
    pub output_dir: PathBuf,
    /// Optional extra CLI arguments forwarded verbatim after `--output-dir <dir>` (zero shell interpolation).
    pub script_args: Vec<String>,
}

/// Structured report returned by [`crate::build_mcad_script`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildMcadScriptReport {
    /// Resolved path of the executed `build123d` script.
    pub script_path: PathBuf,
    /// Resolved output directory containing generated files.
    pub output_dir: PathBuf,
    /// CAD engine version string reported by the bridge.
    pub cad_engine: String,
    /// Complete inventory of exported files found in `output_dir` with byte sizes and SHA-256 digests.
    pub exported_files: Vec<ExportedFileRecord>,
}

/// Request to inspect a STEP file via OpenCASCADE.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InspectStepRequest {
    /// Path to the `.step` or `.stp` file to inspect.
    pub step_path: PathBuf,
}

/// Axis-aligned millimeter bounding box reported by `inspect` and `step-to-glb`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BoundingBoxMm {
    /// Minimum `[x, y, z]` corner in millimeters.
    pub min_mm: [f64; 3],
    /// Maximum `[x, y, z]` corner in millimeters.
    pub max_mm: [f64; 3],
    /// Extent `[dx, dy, dz]` in millimeters.
    pub size_mm: [f64; 3],
}

/// Structured report returned by [`crate::inspect_step`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StepInspectReport {
    /// Resolved path of the inspected STEP file.
    pub step_path: PathBuf,
    /// Lowercase SHA-256 hex digest of the STEP file.
    pub sha256: String,
    /// File size in bytes.
    pub bytes: u64,
    /// Count of `MANIFOLD_SOLID_BREP` entities present in the STEP text.
    pub manifold_solid_brep_count: u64,
    /// Number of solids loaded by OpenCASCADE.
    pub solid_count: u64,
    /// Whether the imported B-Rep topology and all solids passed OpenCASCADE validity checks.
    pub is_valid: bool,
    /// Axis-aligned millimeter bounding box of the imported shape.
    pub bbox: BoundingBoxMm,
    /// Total solid volume in cubic millimeters.
    pub volume_mm3: f64,
}

/// Request to run pairwise OpenCASCADE B-Rep `.intersect()` clash checks across STEP files.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BrepClashRequest {
    /// Two or more `.step` files (MCAD parts and/or KiCad PCB STEP models) to check pairwise.
    pub step_paths: Vec<PathBuf>,
    /// Optional overlap volume threshold in mm^3 (defaults to `1e-4 mm^3` when `None`).
    pub tolerance_mm3: Option<f64>,
}

/// Pairwise clash detail reported when two STEP models intersect beyond the tolerance.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ClashRecord {
    /// Resolved path of the first colliding STEP file.
    pub file_a: PathBuf,
    /// Resolved path of the second colliding STEP file.
    pub file_b: PathBuf,
    /// Exact OpenCASCADE B-Rep intersection volume in cubic millimeters.
    pub volume_mm3: f64,
    /// Minimum `[x, y, z]` corner of the overlapping volume in millimeters.
    pub bbox_min_mm: [f64; 3],
    /// Maximum `[x, y, z]` corner of the overlapping volume in millimeters.
    pub bbox_max_mm: [f64; 3],
}

/// Structured report returned by [`crate::check_brep_clash`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BrepClashReport {
    /// Volume threshold in cubic millimeters used to classify clashes.
    pub tolerance_mm3: f64,
    /// Resolved list of STEP files evaluated.
    pub files_checked: Vec<PathBuf>,
    /// Total number of unordered pairs evaluated.
    pub pairs_checked: u64,
    /// Number of colliding pairs exceeding `tolerance_mm3`.
    pub clash_count: u64,
    /// `true` when zero clashes were detected.
    pub passed: bool,
    /// Detailed list of any colliding pairs.
    pub clashes: Vec<ClashRecord>,
}

/// Request to convert a millimeter STEP file to a meter-scaled binary glTF 2.0 (`.glb`) offline.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StepToGlbRequest {
    /// Path to the input millimeter STEP file.
    pub step_path: PathBuf,
    /// Destination path for the binary `.glb` file.
    pub output_glb: PathBuf,
    /// Optional chordal tessellation deflection in millimeters (defaults to `0.01 mm`).
    pub linear_deflection_mm: Option<f64>,
    /// Optional angular tessellation deflection in radians (defaults to `0.1 rad`).
    pub angular_deflection_rad: Option<f64>,
}

/// Structured report returned by [`crate::convert_step_to_glb`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StepToGlbReport {
    /// Resolved path of the input STEP file.
    pub input_step: PathBuf,
    /// Resolved path of the generated binary `.glb` file.
    pub output_glb: PathBuf,
    /// Size of the generated `.glb` file in bytes.
    pub bytes: u64,
    /// Lowercase SHA-256 hex digest of the generated `.glb` file.
    pub sha256: String,
    /// Applied coordinate scale factor (`0.001` for mm -> m glTF 2.0 units).
    pub scale_factor: f64,
    /// Number of meshes encoded in the glTF 2.0 document.
    pub mesh_count: u64,
    /// Number of scene nodes encoded in the glTF 2.0 document.
    pub node_count: u64,
    /// Axis-aligned millimeter bounding box of the source STEP shape.
    pub bbox: BoundingBoxMm,
}

/// Supported Bambu Lab build plate footprints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BambuBedPreset {
    /// 256 x 256 mm build plate (X1C, P1S, A1).
    Bed256x256,
    /// 180 x 180 mm build plate (A1 mini).
    Bed180x180,
}

impl BambuBedPreset {
    /// Returns the `--bed` CLI value expected by `bambu_3mf.py`.
    pub fn as_cli_arg(self) -> &'static str {
        match self {
            Self::Bed256x256 => "256x256",
            Self::Bed180x180 => "180x180",
        }
    }
}

/// Built-in Bambu Lab print plate presets shipped with OwO hardware.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BambuPlatePreset {
    /// Packs `OWO-V3-COUPON-001` and `OWO-PAD-COUPON-001` together on one bed-dropped plate.
    Gate1CouponPlate,
}

impl BambuPlatePreset {
    /// Returns the `--preset` CLI value expected by `bambu_3mf.py`.
    pub fn as_cli_arg(self) -> &'static str {
        match self {
            Self::Gate1CouponPlate => "gate1-coupon-plate",
        }
    }
}

/// One STEP part to place on a Bambu Lab `.3mf` plate with an explicit AMS extruder slot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BambuPlatePart {
    /// Path to the millimeter STEP file for this part.
    pub step_path: PathBuf,
    /// Display and metadata name written into `Metadata/model_settings.config`.
    pub name: String,
    /// Bambu Lab AMS extruder slot index (`1..=4`).
    pub extruder: u8,
}

/// Request to pack one or more STEP parts (or a built-in preset) into a Bambu Lab `.3mf` plate.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BambuPlateRequest {
    /// Optional built-in plate preset (`Gate1CouponPlate`).
    pub preset: Option<BambuPlatePreset>,
    /// Additional or custom STEP parts to include on the plate.
    pub parts: Vec<BambuPlatePart>,
    /// Build plate bed size (`256x256` or `180x180`).
    pub bed: BambuBedPreset,
    /// Optional edge and inter-part spacing margin in millimeters (must be `>= 4.0 mm`).
    pub margin_mm: Option<f64>,
    /// Optional Bambu Studio plate display name.
    pub plate_name: Option<String>,
    /// Destination path for the Tier 1 + Tier 2 `.3mf` archive.
    pub output_3mf: PathBuf,
    /// Optional destination path for the paired multi-body bed-dropped `.step` assembly.
    pub output_step: Option<PathBuf>,
}

/// Axis-aligned millimeter bounding box of a placed part on the Bambu print bed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PlacedBoundingBoxMm {
    /// Minimum `[x, y, z]` corner on the bed in millimeters (`z` is `0.0` within `1e-4 mm`).
    pub min: [f64; 3],
    /// Maximum `[x, y, z]` corner on the bed in millimeters.
    pub max: [f64; 3],
}

/// Placement and AMS metadata for a single part inside a generated Bambu Lab `.3mf` plate.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PlacedPlatePart {
    /// Part display name embedded in `Metadata/model_settings.config`.
    pub name: String,
    /// Part number embedded in `3D/3dmodel.model`.
    pub part_number: String,
    /// Resolved path of the source STEP file.
    pub source_step: PathBuf,
    /// 3MF `objectid` binding `3D/3dmodel.model` to `Metadata/model_settings.config`.
    pub object_id: String,
    /// Validated Bambu Lab AMS extruder slot (`1..=4`).
    pub extruder: u8,
    /// Verified minimum Z coordinate after bed-drop (`|min_z_mm| <= 1e-4 mm`).
    pub min_z_mm: f64,
    /// Bed-placed millimeter bounding box.
    pub bbox_mm: PlacedBoundingBoxMm,
}

/// Structured report returned by [`crate::build_bambu_3mf_plate`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BambuPlateReport {
    /// Preset name if a preset was used, otherwise `None`.
    pub preset: Option<String>,
    /// Plate display name stored in `Metadata/model_settings.config`.
    pub plate_name: String,
    /// Bed dimensions `[width_mm, depth_mm]`.
    pub bed_mm: [f64; 2],
    /// Applied edge and inter-part margin in millimeters.
    pub margin_mm: f64,
    /// Resolved path to the generated Tier 1 + Tier 2 `.3mf` file.
    pub output_3mf: PathBuf,
    /// Lowercase SHA-256 hex digest of the generated `.3mf` file.
    pub sha256_3mf: String,
    /// File size of the generated `.3mf` archive in bytes.
    pub bytes_3mf: u64,
    /// Resolved path to the paired multi-body bed-dropped `.step` file.
    pub output_step: PathBuf,
    /// Lowercase SHA-256 hex digest of the paired `.step` file.
    pub sha256_step: String,
    /// File size of the paired `.step` file in bytes.
    pub bytes_step: u64,
    /// Bed-placed parts with their 3MF object IDs, AMS slots, and bounding boxes.
    pub parts: Vec<PlacedPlatePart>,
}

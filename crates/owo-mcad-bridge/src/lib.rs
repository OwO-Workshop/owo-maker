//! Headless offline `build123d` / OpenCASCADE MCAD bridge and zero-GUI Bambu Lab `.3mf` plate
//! builder for OwO CAD MCP (`ADR-0014`, `ADR-0015`).

#[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
compile_error!("owo-mcad-bridge only supports Apple Silicon macOS (aarch64-apple-darwin)");

mod bridge;
mod error;
mod types;

pub use bridge::{
    DEFAULT_ALLOWLIST_PATH, DEFAULT_BRIDGE_MAX_OUTPUT_BYTES, DEFAULT_BRIDGE_TIMEOUT,
    DEFAULT_HOMEBREW_DYLD_PATH, MAX_AMS_EXTRUDER_SLOT, MIN_AMS_EXTRUDER_SLOT, MIN_PLATE_MARGIN_MM,
    McadBridgeConfig, build_bambu_3mf_plate, build_mcad, build_mcad_script, check_brep_clash,
    convert_step_to_glb, inspect_step,
};
pub use error::{McadBridgeError, McadBridgeResult};
pub use types::{
    BambuBedPreset, BambuPlatePart, BambuPlatePreset, BambuPlateReport, BambuPlateRequest,
    BoundingBoxMm, BrepClashReport, BrepClashRequest, BuildMcadReport, BuildMcadRequest,
    BuildMcadScriptReport, BuildMcadScriptRequest, BuildPartRecord, ClashRecord,
    ExportedFileRecord, InspectStepRequest, McadTarget, PlacedBoundingBoxMm, PlacedPlatePart,
    StepInspectReport, StepToGlbReport, StepToGlbRequest,
};

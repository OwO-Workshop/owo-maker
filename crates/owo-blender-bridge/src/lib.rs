//! Read-only headless Blender 5.2 LTS BVH, manifold, render, and Digital Twin bridge.

#[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
compile_error!("owo-blender-bridge only supports Apple Silicon macOS (aarch64-apple-darwin)");

mod error;
mod resolve;
mod runner;
mod schema;

pub use error::{BlenderBridgeError, BlenderBridgeResult};
pub use resolve::{
    BLENDER_PATH_NAME, BlenderVersion, DEFAULT_MACOS_BLENDER_BIN, ENV_OWO_BLENDER_BIN,
    MIN_BLENDER_MAJOR, MIN_BLENDER_MINOR, VERSION_CHECK_TIMEOUT, parse_blender_version,
    resolve_blender_binary, resolve_blender_binary_with_seams, verify_blender_version,
};
pub use runner::{
    BlenderBridge, BlenderBridgeConfig, DEFAULT_JOB_TIMEOUT, DEFAULT_RUNNER_SCRIPT_RELPATH,
    MAX_REPORT_BYTES, build_blender_cli_args,
};
pub use schema::{
    BlenderJobReport, BlenderJobSpec, BoundingBoxMm, CadInputSpec, CollisionMatrixReport,
    CollisionMatrixSpec, CollisionPairReport, DatumCheckReport, DatumCheckSpec, GlbExportReport,
    GlbExportSpec, ImportedPartReport, JOB_SCHEMA_VERSION, MeshAuditReport, MeshAuditSpec,
    RenderEngine, RenderReport, RenderSpec, StlExportReport, StlExportSpec, UsbcPortSweepSpec,
    UsbcSweepReport,
};

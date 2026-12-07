//! Turnkey **PCBWay** (`01`–`05` unzipped dirs) and **Bambu Lab** 3D print release packager
//! enforcing declarative Gate 1 `#22` holds (`hardware/release-gates.toml`), ECAD/Blender
//! pre-flight verification gates, MPN banlist hard-fails, negation-aware Black & Gold PCB finish
//! locks, exact 1:1 BOM↔CPL parity, and deterministic SHA-256 `release-manifest.json` outputs.

#![forbid(unsafe_code)]

#[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
compile_error!("owo-fab-pack only supports Apple Silicon macOS (aarch64-apple-darwin)");

pub mod bambu;
pub mod checks;
pub mod dfm;
pub mod error;
pub mod gates;
pub mod manifest;
pub mod pcbway;

pub use bambu::{
    BAMBU_STUDIO_PATH_NAME, BambuBlenderGateSource, BambuBundleReport, BambuBundleRequest,
    BambuPlateSource, BambuSlicerDiscovery, DEFAULT_MACOS_BAMBU_STUDIO_BIN, DEFAULT_SLICER_TIMEOUT,
    ENV_BAMBU_STUDIO_CLI, PRINTABILITY_REPORT_FILENAME, PrintabilityReport,
    build_bambu_studio_slice_args, detect_bambu_studio_cli, detect_bambu_studio_cli_with_seams,
    package_bambu_bundle,
};
pub use checks::{
    BambuPrintGateThresholds, BambuPrintabilitySummary, DEFAULT_MIN_FDM_WALL_MM,
    EcadPreflightSummary, PartPrintabilityRecord, check_banned_mpn_str, check_banned_mpns,
    validate_black_and_gold_finish, verify_bambu_blender_preflight, verify_ecad_preflight,
    verify_strict_cpl_parity,
};
pub use dfm::{
    ArtifactCompleteness, DEFAULT_DFM_METRICS_FILENAME, DFM_REPORT_SCHEMA_VERSION, DfmCheckReport,
    DfmCheckRequest, DfmMetrics, DfmProfile, DfmRuleResult, DfmRuleStatus, DfmRuleThresholds,
    load_metrics_file, run_dfm_check,
};
pub use error::{BannedMpnViolation, BlockingGateSummary, FabPackError, FabPackResult};
pub use gates::{
    DEFAULT_RELEASE_GATES_RELPATH, GateEvaluation, GateSnapshot, GateStatus,
    RELEASE_GATES_SCHEMA_VERSION, ReleaseGate, ReleaseGatesConfig, ReleaseMode, default_gates_path,
    evaluate_release_gates, load_release_gates, parse_release_gates_str,
};
pub use manifest::{
    BundleKind, ManifestFileEntry, RELEASE_MANIFEST_FILENAME, RELEASE_MANIFEST_SCHEMA_VERSION,
    ReleaseManifest, collect_bundle_files, sha256_hex_bytes, sha256_hex_file,
    write_release_manifest,
};
pub use pcbway::{
    DEFAULT_PCBWAY_VALIDATOR_RELPATH, DEFAULT_VALIDATOR_TIMEOUT, DIR_CNC_BASE, DIR_CNC_SHELL,
    DIR_DIFFUSER_RIM, DIR_MJF_PROTOTYPE, DIR_PCB_PCBA, EcadPreflightReports, McadPackSource,
    PcbCamSource, PcbPackInput, PcbWayPackReport, PcbWayPackRequest, PcbWayScope,
    package_pcbway_release, run_pcbway_validator, stamp_hold_banner,
};

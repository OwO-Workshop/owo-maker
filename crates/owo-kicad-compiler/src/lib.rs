//! Serialized headless `kicad-cli` 10.x compiler adapter and deterministic PCBWay CAM normalizer.
//!
//! Enforces process-wide mutex serialization across every `kicad-cli` invocation, `-o <file>`
//! structured JSON parsing immune to stderr noise, a compile-time and content-hash-verified
//! [`RefilledBoard`] witness guaranteeing `pcb drc --refill-zones --save-board` runs before any
//! 3D/render/CAM export, deterministic `.GL2`/`.GL3` Gerber renaming, flat sorted ZIP packaging
//! with byte-identical Black & Gold `FAB-NOTES.txt`, and BOM-driven Hybrid-preserving mm CPL
//! normalization.

#![forbid(unsafe_code)]

pub mod error;
pub mod ops;
pub mod pcbway;
pub mod runner;
pub mod zip;

pub use error::{KicadCompilerError, KicadCompilerResult};
pub use ops::{
    AssemblySide, BoardStatsReport, BomExportOptions, DEFAULT_RENDER_HEIGHT_PX,
    DEFAULT_RENDER_WIDTH_PX, DrcReport, DrcRunOutput, DrcViolation, ErcReport, ErcSheetReport,
    ErcViolation, ExportedPdfs, GerbersAndDrillOutput, JobsetRunOptions, JobsetRunOutput,
    PCBWAY_FOUR_LAYER_GERBER_LIST, RefilledBoard, RenderBoardOptions, RenderQuality, RenderSide,
    build_export_bom_args, build_export_drill_args, build_export_gerbers_args,
    build_export_glb_args, build_export_ipcd356_args, build_export_pcb_assembly_pdf_args,
    build_export_pos_args, build_export_sch_pdf_args, build_export_stats_args,
    build_export_step_args, build_jobset_run_args, build_pcb_drc_args, build_render_board_args,
    build_sch_erc_args, build_sch_netlist_args,
};
pub use pcbway::{
    BomMountType, BomRow, CplRow, FabNotesSpec, NormalizedGerberFile, PcbWayCamOutput,
    PcbWayCamRequest, format_pcbway_bom_csv, format_pcbway_cpl_csv, map_gerber_filename_to_pcbway,
    normalize_cpl_from_bom, normalize_gerber_and_drill_dir, render_fab_notes,
};
pub use runner::{
    DEFAULT_COMMAND_TIMEOUT, DEFAULT_MACOS_KICAD_CLI, DEFAULT_MAX_ARTIFACT_BYTES,
    DEFAULT_MAX_REPORT_BYTES, ENV_OWO_KICAD_CLI, KICAD_CLI_PATH_NAME, KicadRunner,
    KicadRunnerConfig, KicadVersion, REQUIRED_KICAD_MAJOR, VERSION_CHECK_TIMEOUT,
    parse_kicad_version, resolve_kicad_cli, resolve_kicad_cli_with_seams, verify_kicad_version,
};
pub use zip::{ZipEntry, build_deterministic_flat_zip};

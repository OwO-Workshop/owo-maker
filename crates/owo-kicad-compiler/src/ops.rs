//! Typed headless `kicad-cli` 10.x command builders, report parsers, and [`RefilledBoard`] witness.

use std::ffi::OsString;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use owo_cad_fs::{ProcessOutput, atomic_write_private, ensure_private_dir};
use serde::{Deserialize, Serialize};

use crate::error::{KicadCompilerError, KicadCompilerResult};
use crate::runner::{
    KicadRunner, compute_sha256, extract_diagnostic_excerpt, read_bounded_regular_file,
    reject_forbidden_system_temp_dir, split_target_output_path,
};

/// Exit codes accepted from `kicad-cli sch erc` and `kicad-cli pcb drc`.
///
/// Without `--exit-code-violations`, `kicad-cli` returns `0` even when violations exist;
/// with `--exit-code-violations` (or mock runners), it returns `5` on violations. Callers MUST
/// always inspect `report.is_clean()` / `report.error_count()` rather than relying on exit code `0`.
const CHECK_ALLOWED_EXIT_CODES: [i32; 2] = [0, 5];
/// Exit code accepted from standard `kicad-cli` export and render operations (`0` only).
const EXPORT_ALLOWED_EXIT_CODES: [i32; 1] = [0];
/// Complete 11-layer PCBWay 4-layer Gerber layer list passed to `pcb export gerbers -l`.
pub const PCBWAY_FOUR_LAYER_GERBER_LIST: &str =
    "F.Cu,In1.Cu,In2.Cu,B.Cu,F.Mask,B.Mask,F.Silkscreen,B.Silkscreen,F.Paste,B.Paste,Edge.Cuts";
/// Default width in pixels for headless `kicad-cli pcb render`.
pub const DEFAULT_RENDER_WIDTH_PX: u32 = 1280;
/// Default height in pixels for headless `kicad-cli pcb render`.
pub const DEFAULT_RENDER_HEIGHT_PX: u32 = 720;
/// Shared flags required by both `pcb export step` and `pcb export glb` (`RULE-027`).
const COMMON_3D_EXPORT_FLAGS: [&str; 7] = [
    "--force",
    "--subst-models",
    "--drill-origin",
    "--no-dnp",
    "--include-tracks",
    "--include-pads",
    "--include-zones",
];

/// Converts static string CLI flags into an `OsString` vector (`RULE-027`).
fn os_args(flags: &[&str]) -> Vec<OsString> {
    flags.iter().map(OsString::from).collect()
}

/// Single ERC violation parsed from `kicad-cli sch erc --format json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ErcViolation {
    /// KiCad violation type identifier.
    #[serde(rename = "type", default)]
    pub violation_type: String,
    /// Human-readable violation description.
    #[serde(default)]
    pub description: String,
    /// Violation severity (`error`, `warning`, `exclusion`, `ignore`).
    #[serde(default)]
    pub severity: String,
    /// Whether this violation is excluded in the schematic.
    #[serde(default)]
    pub excluded: bool,
}

/// Per-sheet ERC results inside an [`ErcReport`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ErcSheetReport {
    /// Hierarchical sheet path.
    #[serde(default)]
    pub path: String,
    /// Sheet UUID path.
    #[serde(default)]
    pub uuid_path: String,
    /// Violations reported on this sheet.
    #[serde(default)]
    pub violations: Vec<ErcViolation>,
}

/// Structured report parsed from `kicad-cli sch erc --format json -o <out.json>`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ErcReport {
    /// Source schematic filename reported by KiCad.
    #[serde(default)]
    pub source: String,
    /// KiCad version string embedded in the report.
    #[serde(default)]
    pub kicad_version: String,
    /// Coordinate units (`mm`).
    #[serde(default)]
    pub coordinate_units: String,
    /// Per-sheet violation lists.
    #[serde(default)]
    pub sheets: Vec<ErcSheetReport>,
}

impl ErcReport {
    /// Returns the total count of non-excluded `error` severity ERC violations across all sheets.
    pub fn error_count(&self) -> usize {
        self.sheets
            .iter()
            .flat_map(|sheet| sheet.violations.iter())
            .filter(|v| !v.excluded && v.severity.eq_ignore_ascii_case("error"))
            .count()
    }

    /// Returns the total count of non-excluded `warning` severity ERC violations across all sheets.
    pub fn warning_count(&self) -> usize {
        self.sheets
            .iter()
            .flat_map(|sheet| sheet.violations.iter())
            .filter(|v| !v.excluded && v.severity.eq_ignore_ascii_case("warning"))
            .count()
    }

    /// Returns `true` when zero non-excluded ERC errors were reported.
    pub fn is_clean(&self) -> bool {
        self.error_count() == 0
    }
}

/// Single DRC violation parsed from `kicad-cli pcb drc --format json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DrcViolation {
    /// KiCad DRC violation type identifier.
    #[serde(rename = "type", default)]
    pub violation_type: String,
    /// Human-readable violation description.
    #[serde(default)]
    pub description: String,
    /// Violation severity (`error`, `warning`, `exclusion`, `ignore`).
    #[serde(default)]
    pub severity: String,
    /// Whether this violation is excluded in the board.
    #[serde(default)]
    pub excluded: bool,
}

/// Structured report parsed from `kicad-cli pcb drc --format json -o <out.json>`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DrcReport {
    /// Source PCB filename reported by KiCad.
    #[serde(default)]
    pub source: String,
    /// KiCad version string embedded in the report.
    #[serde(default)]
    pub kicad_version: String,
    /// Coordinate units (`mm`).
    #[serde(default)]
    pub coordinate_units: String,
    /// General DRC violations.
    #[serde(default)]
    pub violations: Vec<DrcViolation>,
    /// Unconnected net item violations.
    #[serde(default)]
    pub unconnected_items: Vec<DrcViolation>,
    /// Schematic parity violations (`--schematic-parity`).
    #[serde(default)]
    pub schematic_parity: Vec<DrcViolation>,
}

impl DrcReport {
    /// Returns an iterator over every violation across DRC, unconnected items, and schematic parity.
    fn all_violations(&self) -> impl Iterator<Item = &DrcViolation> {
        self.violations
            .iter()
            .chain(self.unconnected_items.iter())
            .chain(self.schematic_parity.iter())
    }

    /// Returns the total count of non-excluded `error` severity violations across DRC, unconnected items, and schematic parity.
    pub fn error_count(&self) -> usize {
        self.all_violations()
            .filter(|v| !v.excluded && v.severity.eq_ignore_ascii_case("error"))
            .count()
    }

    /// Returns the total count of non-excluded `warning` severity violations across DRC, unconnected items, and schematic parity.
    pub fn warning_count(&self) -> usize {
        self.all_violations()
            .filter(|v| !v.excluded && v.severity.eq_ignore_ascii_case("warning"))
            .count()
    }

    /// Returns the count of non-excluded, non-ignored unconnected items.
    pub fn unconnected_count(&self) -> usize {
        self.unconnected_items
            .iter()
            .filter(|v| {
                !v.excluded
                    && !v.severity.eq_ignore_ascii_case("exclusion")
                    && !v.severity.eq_ignore_ascii_case("ignore")
            })
            .count()
    }

    /// Returns `true` when zero non-excluded DRC errors, unconnected errors, or parity errors exist.
    pub fn is_clean(&self) -> bool {
        self.error_count() == 0
    }
}

/// Compile-time and content-hash witness proving `pcb drc --refill-zones --save-board` completed
/// on a board and that the board on disk has not been mutated since the refill pass.
///
/// `kicad-cli pcb export step/glb` and `pcb render` do NOT refill copper zones on their own, so
/// every 3D, render, and PCBWay CAM export requires a [`RefilledBoard`] produced exclusively by
/// [`KicadRunner::run_pcb_drc`] with `save_board = true` (or [`KicadRunner::refill_board_for_export`]).
///
/// Direct construction outside `owo-kicad-compiler` is impossible because fields are private:
///
/// ```compile_fail
/// use std::path::PathBuf;
/// use owo_kicad_compiler::{DrcReport, RefilledBoard};
///
/// let _forged = RefilledBoard {
///     pcb_path: PathBuf::from("board.kicad_pcb"),
///     pcb_sha256: [0_u8; 32],
///     drc_report: DrcReport {
///         source: String::new(),
///         kicad_version: String::new(),
///         coordinate_units: String::new(),
///         violations: Vec::new(),
///         unconnected_items: Vec::new(),
///         schematic_parity: Vec::new(),
///     },
/// };
/// ```
#[derive(Debug, Clone)]
pub struct RefilledBoard {
    /// Canonical path to the saved PCB whose copper zones were refilled.
    pcb_path: PathBuf,
    /// SHA-256 digest of `pcb_path` captured immediately after `--refill-zones --save-board`.
    pcb_sha256: [u8; 32],
    /// DRC report captured during the `--refill-zones --save-board` pass.
    drc_report: DrcReport,
}

impl RefilledBoard {
    /// Returns the path of the board whose zones were refilled and saved.
    pub fn pcb_path(&self) -> &Path {
        &self.pcb_path
    }

    /// Returns the SHA-256 content digest captured immediately after zone refill.
    pub fn pcb_sha256(&self) -> &[u8; 32] {
        &self.pcb_sha256
    }

    /// Returns the DRC report captured while refilling zones.
    pub fn drc_report(&self) -> &DrcReport {
        &self.drc_report
    }

    /// Fails closed if the witness's DRC report contains any non-excluded error violations.
    pub fn require_clean_drc(&self) -> KicadCompilerResult<()> {
        let errors = self.drc_report.error_count();
        if errors > 0 {
            return Err(KicadCompilerError::InvalidInput {
                reason: format!(
                    "refilled board `{}` has {errors} non-excluded DRC error(s)",
                    self.pcb_path.display()
                ),
            });
        }
        Ok(())
    }

    /// Verifies that the board on disk is still a non-symlink regular file whose SHA-256 digest
    /// matches the saved zone-refilled board (`max_bytes` bounded).
    pub(crate) fn verify_fresh(&self, max_bytes: u64) -> KicadCompilerResult<()> {
        let bytes =
            read_bounded_regular_file(&self.pcb_path, max_bytes, "verify refilled board freshness")
                .map_err(|err| KicadCompilerError::StaleBoardWitness {
                    path: self.pcb_path.clone(),
                    reason: err.to_string(),
                })?;
        if compute_sha256(&bytes) != self.pcb_sha256 {
            return Err(KicadCompilerError::StaleBoardWitness {
                path: self.pcb_path.clone(),
                reason: "board file changed on disk after zone-refill DRC; re-run run_pcb_drc(..., true)"
                    .to_owned(),
            });
        }
        Ok(())
    }
}

/// Output returned by [`KicadRunner::run_pcb_drc`].
#[derive(Debug, Clone)]
pub struct DrcRunOutput {
    /// Parsed structured JSON DRC report. Always inspect `report.is_clean()` / `report.error_count()`.
    pub report: DrcReport,
    /// Witness token populated ONLY when `save_board == true`.
    pub refilled_board: Option<RefilledBoard>,
    /// Raw process exit code reported by `kicad-cli` (`0` when `--exit-code-violations` is unset,
    /// or `5` when violations exist under `--exit-code-violations` / mock runners).
    pub exit_code: i32,
}

/// Raw Gerber and Excellon drill output paths produced before PCBWay normalization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GerbersAndDrillOutput {
    /// Directory containing raw `--no-protel-ext` Gerber files.
    pub gerber_dir: PathBuf,
    /// Directory containing raw Excellon drill files and optional drill report.
    pub drill_dir: PathBuf,
    /// Path to generated drill hit report (`*-drl_rpt.txt`), when emitted.
    pub drill_report_path: Option<PathBuf>,
}

/// Options controlling `kicad-cli sch export bom` fields and grouping.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BomExportOptions {
    /// Comma-separated KiCad symbol fields to export.
    pub fields: String,
    /// Comma-separated CSV column labels matching `fields`.
    pub labels: String,
    /// Comma-separated fields used for row grouping.
    pub group_by: String,
    /// Whether to pass `--exclude-dnp`.
    pub exclude_dnp: bool,
}

impl Default for BomExportOptions {
    fn default() -> Self {
        Self {
            fields: "Reference,Value,Footprint,Manufacturer,MPN,Description,MountType,QUANTITY,DNP"
                .to_owned(),
            labels: "Designator,Value,Package,Manufacturer,MPN,Description,Type,Qty,DNP".to_owned(),
            group_by: "Value,Footprint,MPN,MountType,DNP".to_owned(),
            exclude_dnp: false,
        }
    }
}

/// Board face for Assembly PDF plots.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AssemblySide {
    /// Front assembly plot (`F.Fab,F.Silkscreen,Edge.Cuts`).
    Top,
    /// Mirrored back assembly plot (`B.Fab,B.Silkscreen,Edge.Cuts`).
    Bottom,
}

/// Paths of exported vector PDFs (`Assembly-Top.pdf`, `Assembly-Bottom.pdf`, optional schematic).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportedPdfs {
    /// Top-side assembly and polarity drawing PDF.
    pub assembly_top: PathBuf,
    /// Mirrored bottom-side assembly and polarity drawing PDF.
    pub assembly_bottom: PathBuf,
    /// Optional schematic vector PDF when a `.kicad_sch` path was provided.
    pub schematic: Option<PathBuf>,
}

/// Camera viewpoint for `kicad-cli pcb render`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RenderSide {
    /// Top face (`+Z`).
    Top,
    /// Bottom face (`-Z`).
    Bottom,
    /// Left side (`-X`).
    Left,
    /// Right side (`+X`).
    Right,
    /// Front side (`-Y`).
    Front,
    /// Back side (`+Y`).
    Back,
}

impl RenderSide {
    /// Returns the exact CLI value accepted by `kicad-cli pcb render --side`.
    pub const fn as_cli_str(self) -> &'static str {
        match self {
            Self::Top => "top",
            Self::Bottom => "bottom",
            Self::Left => "left",
            Self::Right => "right",
            Self::Front => "front",
            Self::Back => "back",
        }
    }
}

/// Quality preset for `kicad-cli pcb render`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RenderQuality {
    /// Fast basic render.
    Basic,
    /// High-quality raytraced render.
    High,
}

impl RenderQuality {
    /// Returns the exact CLI value accepted by `kicad-cli pcb render --quality`.
    pub const fn as_cli_str(self) -> &'static str {
        match self {
            Self::Basic => "basic",
            Self::High => "high",
        }
    }
}

/// Options for headless `kicad-cli pcb render`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RenderBoardOptions {
    /// Output image width in pixels (must be `> 0`).
    pub width: u32,
    /// Output image height in pixels (must be `> 0`).
    pub height: u32,
    /// Camera side preset.
    pub side: RenderSide,
    /// Render quality preset.
    pub quality: RenderQuality,
    /// Background mode (`""`, `"default"`, `"transparent"`, or `"opaque"`).
    pub background: String,
    /// Whether to use perspective projection.
    pub perspective: bool,
    /// Whether to render floor shadows.
    pub floor: bool,
    /// Optional camera zoom factor (must be finite and `> 0.0`).
    pub zoom: Option<f64>,
    /// Optional Euler rotation angles (`"X,Y,Z"`).
    pub rotate: Option<String>,
}

impl RenderBoardOptions {
    /// Validates all render option fields before invoking `kicad-cli pcb render` (`PROG-064`).
    pub fn validate(&self) -> KicadCompilerResult<()> {
        if self.width == 0 || self.height == 0 {
            return Err(KicadCompilerError::InvalidInput {
                reason: "render width and height must be greater than zero".to_owned(),
            });
        }
        if !matches!(
            self.background.as_str(),
            "" | "default" | "transparent" | "opaque"
        ) {
            return Err(KicadCompilerError::InvalidInput {
                reason: format!(
                    "unsupported render background `{}`; expected default, transparent, or opaque",
                    self.background
                ),
            });
        }
        if let Some(zoom) = self.zoom
            && (!zoom.is_finite() || zoom <= 0.0)
        {
            return Err(KicadCompilerError::InvalidInput {
                reason: format!("render zoom must be finite and positive, got {zoom}"),
            });
        }
        Ok(())
    }
}

impl Default for RenderBoardOptions {
    fn default() -> Self {
        Self {
            width: DEFAULT_RENDER_WIDTH_PX,
            height: DEFAULT_RENDER_HEIGHT_PX,
            side: RenderSide::Top,
            quality: RenderQuality::Basic,
            background: "transparent".to_owned(),
            perspective: false,
            floor: false,
            zoom: None,
            rotate: None,
        }
    }
}

/// Structured board statistics report parsed from `kicad-cli pcb export stats --format json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BoardStatsReport {
    /// Raw structured JSON object emitted by `kicad-cli pcb export stats --format json`.
    pub raw: serde_json::Value,
}

/// Options governing headless `kicad-cli jobset run` execution.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobsetRunOptions {
    /// Stop processing jobs sequentially on the first failure (`--stop-on-error`).
    pub stop_on_error: bool,
    /// Optional single jobset output name (`--output <name>`). Omit to run all outputs.
    pub output_name: Option<String>,
}

impl JobsetRunOptions {
    /// Validates user-supplied jobset options fail-closed against control/flag injection.
    pub fn validate(&self) -> KicadCompilerResult<()> {
        if let Some(ref name) = self.output_name
            && (name.is_empty()
                || name.starts_with('-')
                || name.contains('/')
                || name.contains('\\')
                || name.chars().any(char::is_control))
        {
            return Err(KicadCompilerError::InvalidInput {
                reason: format!(
                    "jobset output_name `{name}` must be non-empty without leading '-', path separators, or control characters"
                ),
            });
        }
        Ok(())
    }
}

/// Structured result returned by [`KicadRunner::run_jobset`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobsetRunOutput {
    /// Canonical `.kicad_pro` project file passed to `kicad-cli jobset run`.
    pub project_path: PathBuf,
    /// Canonical `.kicad_jobset` file executed.
    pub jobset_path: PathBuf,
    /// Optional single output name requested.
    pub output_name: Option<String>,
    /// Whether `--stop-on-error` was passed.
    pub stop_on_error: bool,
    /// Captured `kicad-cli` stdout.
    pub stdout: String,
    /// Captured `kicad-cli` stderr.
    pub stderr: String,
}

/// Builds exact CLI args for `kicad-cli sch erc --severity-all --format json --units mm -o <out.json> <sch>`.
pub fn build_sch_erc_args(sch_path: &Path, output_json: &Path) -> Vec<OsString> {
    let mut args = os_args(&[
        "sch",
        "erc",
        "--severity-all",
        "--format",
        "json",
        "--units",
        "mm",
        "-o",
    ]);
    args.push(output_json.as_os_str().to_os_string());
    args.push(sch_path.as_os_str().to_os_string());
    args
}

/// Builds exact CLI args for `kicad-cli sch export netlist --format kicadsexpr -o <out.net> <sch>`.
pub fn build_sch_netlist_args(sch_path: &Path, output_net: &Path) -> Vec<OsString> {
    let mut args = os_args(&["sch", "export", "netlist", "--format", "kicadsexpr", "-o"]);
    args.push(output_net.as_os_str().to_os_string());
    args.push(sch_path.as_os_str().to_os_string());
    args
}

/// Builds exact CLI args for `kicad-cli pcb drc --refill-zones [--save-board] --schematic-parity
/// --all-track-errors --severity-all --format json --units mm -o <out.json> <pcb>`.
pub fn build_pcb_drc_args(pcb_path: &Path, output_json: &Path, save_board: bool) -> Vec<OsString> {
    let mut args = os_args(&["pcb", "drc", "--refill-zones"]);
    if save_board {
        args.push(OsString::from("--save-board"));
    }
    args.extend(os_args(&[
        "--schematic-parity",
        "--all-track-errors",
        "--severity-all",
        "--format",
        "json",
        "--units",
        "mm",
        "-o",
    ]));
    args.push(output_json.as_os_str().to_os_string());
    args.push(pcb_path.as_os_str().to_os_string());
    args
}

/// Builds exact CLI args for `kicad-cli pcb export gerbers` (`--no-protel-ext` + 11 PCBWay layers).
pub fn build_export_gerbers_args(pcb_path: &Path, output_dir: &Path) -> Vec<OsString> {
    let mut args = os_args(&[
        "pcb",
        "export",
        "gerbers",
        "--no-protel-ext",
        "--use-drill-file-origin",
        "--precision",
        "6",
        "--subtract-soldermask",
        "--no-x2",
        "--check-zones",
        "-l",
        PCBWAY_FOUR_LAYER_GERBER_LIST,
        "-o",
    ]);
    args.push(output_dir.as_os_str().to_os_string());
    args.push(pcb_path.as_os_str().to_os_string());
    args
}

/// Builds exact CLI args for `kicad-cli pcb export drill` (Excellon mm, separate PTH/NPTH, report).
pub fn build_export_drill_args(pcb_path: &Path, output_dir: &Path) -> Vec<OsString> {
    let mut args = os_args(&[
        "pcb",
        "export",
        "drill",
        "--format",
        "excellon",
        "--drill-origin",
        "plot",
        "--excellon-units",
        "mm",
        "--excellon-zeros-format",
        "decimal",
        "--excellon-oval-format",
        "alternate",
        "--excellon-separate-th",
        "--generate-report",
        "-o",
    ]);
    args.push(output_dir.as_os_str().to_os_string());
    args.push(pcb_path.as_os_str().to_os_string());
    args
}

/// Builds exact CLI args for `kicad-cli pcb export pos` (`--units mm`, omitting `--smd-only` so
/// Hybrid parts such as `GCT USB4105-GF-A` are never dropped).
pub fn build_export_pos_args(pcb_path: &Path, output_csv: &Path) -> Vec<OsString> {
    let mut args = os_args(&[
        "pcb",
        "export",
        "pos",
        "--format",
        "csv",
        "--units",
        "mm",
        "--side",
        "both",
        "--use-drill-file-origin",
        "--exclude-dnp",
        "-o",
    ]);
    args.push(output_csv.as_os_str().to_os_string());
    args.push(pcb_path.as_os_str().to_os_string());
    args
}

/// Builds exact CLI args for `kicad-cli sch export bom` with range collapsing disabled.
pub fn build_export_bom_args(
    sch_path: &Path,
    output_csv: &Path,
    options: &BomExportOptions,
) -> Vec<OsString> {
    let mut args = os_args(&[
        "sch",
        "export",
        "bom",
        "--fields",
        &options.fields,
        "--labels",
        &options.labels,
        "--ref-delimiter",
        ",",
        // Empty range delimiter prevents KiCad from collapsing `R1,R2,R3` into `R1-R3`.
        "--ref-range-delimiter",
        "",
    ]);
    if !options.group_by.is_empty() {
        args.extend(os_args(&["--group-by", &options.group_by]));
    }
    if options.exclude_dnp {
        args.push(OsString::from("--exclude-dnp"));
    }
    args.push(OsString::from("-o"));
    args.push(output_csv.as_os_str().to_os_string());
    args.push(sch_path.as_os_str().to_os_string());
    args
}

/// Builds exact CLI args for `kicad-cli sch export pdf -o <out.pdf> <sch>`.
pub fn build_export_sch_pdf_args(sch_path: &Path, output_pdf: &Path) -> Vec<OsString> {
    let mut args = os_args(&["sch", "export", "pdf", "-o"]);
    args.push(output_pdf.as_os_str().to_os_string());
    args.push(sch_path.as_os_str().to_os_string());
    args
}

/// Builds exact CLI args for `kicad-cli pcb export pdf` (single-file Top or mirrored Bottom Assembly PDF).
pub fn build_export_pcb_assembly_pdf_args(
    pcb_path: &Path,
    output_pdf: &Path,
    side: AssemblySide,
) -> Vec<OsString> {
    let layers = match side {
        AssemblySide::Top => "F.Fab,F.Silkscreen,Edge.Cuts",
        AssemblySide::Bottom => "B.Fab,B.Silkscreen,Edge.Cuts",
    };
    let mut args = os_args(&[
        "pcb",
        "export",
        "pdf",
        "--mode-single",
        "--layers",
        layers,
        "--sketch-pads-on-fab-layers",
        "--crossout-DNP-footprints-on-fab-layers",
        "--check-zones",
    ]);
    if matches!(side, AssemblySide::Bottom) {
        args.push(OsString::from("--mirror"));
    }
    args.push(OsString::from("-o"));
    args.push(output_pdf.as_os_str().to_os_string());
    args.push(pcb_path.as_os_str().to_os_string());
    args
}

/// Builds exact CLI args for `kicad-cli pcb export step`.
pub fn build_export_step_args(pcb_path: &Path, output_step: &Path) -> Vec<OsString> {
    let mut args = os_args(&["pcb", "export", "step"]);
    args.extend(os_args(&COMMON_3D_EXPORT_FLAGS));
    args.push(OsString::from("-o"));
    args.push(output_step.as_os_str().to_os_string());
    args.push(pcb_path.as_os_str().to_os_string());
    args
}

/// Builds exact CLI args for `kicad-cli pcb export glb` (STEP flags + soldermask, silkscreen, via cuts).
pub fn build_export_glb_args(pcb_path: &Path, output_glb: &Path) -> Vec<OsString> {
    let mut args = os_args(&["pcb", "export", "glb"]);
    args.extend(os_args(&COMMON_3D_EXPORT_FLAGS));
    args.extend(os_args(&[
        "--include-soldermask",
        "--include-silkscreen",
        "--cut-vias-in-body",
        "-o",
    ]));
    args.push(output_glb.as_os_str().to_os_string());
    args.push(pcb_path.as_os_str().to_os_string());
    args
}

/// Builds exact CLI args for `kicad-cli pcb render`.
pub fn build_render_board_args(
    pcb_path: &Path,
    output_image: &Path,
    options: &RenderBoardOptions,
) -> Vec<OsString> {
    let width_str = options.width.to_string();
    let height_str = options.height.to_string();
    let mut args = os_args(&[
        "pcb",
        "render",
        "--width",
        &width_str,
        "--height",
        &height_str,
        "--side",
        options.side.as_cli_str(),
        "--quality",
        options.quality.as_cli_str(),
        "--use-board-stackup-colors",
    ]);
    if !options.background.is_empty() {
        args.extend(os_args(&["--background", &options.background]));
    }
    if options.perspective {
        args.push(OsString::from("--perspective"));
    }
    if options.floor {
        args.push(OsString::from("--floor"));
    }
    if let Some(zoom) = options.zoom {
        let zoom_str = zoom.to_string();
        args.extend(os_args(&["--zoom", &zoom_str]));
    }
    if let Some(rotate) = &options.rotate {
        args.extend(os_args(&["--rotate", rotate]));
    }
    args.push(OsString::from("-o"));
    args.push(output_image.as_os_str().to_os_string());
    args.push(pcb_path.as_os_str().to_os_string());
    args
}

/// Builds exact CLI args for `kicad-cli pcb export stats --format json --units mm -o <out.json> <pcb>`.
pub fn build_export_stats_args(pcb_path: &Path, output_json: &Path) -> Vec<OsString> {
    let mut args = os_args(&[
        "pcb", "export", "stats", "--format", "json", "--units", "mm", "-o",
    ]);
    args.push(output_json.as_os_str().to_os_string());
    args.push(pcb_path.as_os_str().to_os_string());
    args
}

/// Builds exact CLI args for `kicad-cli pcb export ipcd356 -o <out.d356> <pcb>`.
pub fn build_export_ipcd356_args(pcb_path: &Path, output_d356: &Path) -> Vec<OsString> {
    let mut args = os_args(&["pcb", "export", "ipcd356", "-o"]);
    args.push(output_d356.as_os_str().to_os_string());
    args.push(pcb_path.as_os_str().to_os_string());
    args
}

/// Builds exact CLI args for `kicad-cli jobset run [--stop-on-error] --file <jobset> [--output <name>] <project>`.
pub fn build_jobset_run_args(
    project_path: &Path,
    jobset_path: &Path,
    options: &JobsetRunOptions,
) -> Vec<OsString> {
    let mut args = os_args(&["jobset", "run"]);
    if options.stop_on_error {
        args.push(OsString::from("--stop-on-error"));
    }
    args.push(OsString::from("--file"));
    args.push(jobset_path.as_os_str().to_os_string());
    if let Some(ref output_name) = options.output_name {
        args.push(OsString::from("--output"));
        args.push(OsString::from(output_name));
    }
    args.push(project_path.as_os_str().to_os_string());
    args
}

/// Canonicalizes `path` first and verifies it resolves to a regular file.
pub(crate) fn ensure_input_file(path: &Path, label: &str) -> KicadCompilerResult<PathBuf> {
    let canonical = match fs::canonicalize(path) {
        Ok(canonical) => canonical,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return Err(KicadCompilerError::InvalidInput {
                reason: format!("{label} does not exist: `{}`", path.display()),
            });
        }
        Err(source) => {
            return Err(KicadCompilerError::Io {
                context: "canonicalize KiCad input file",
                source,
            });
        }
    };
    let meta = fs::metadata(&canonical).map_err(|source| KicadCompilerError::Io {
        context: "inspect canonical KiCad input file",
        source,
    })?;
    if !meta.is_file() {
        return Err(KicadCompilerError::InvalidInput {
            reason: format!("{label} is not a regular file: `{}`", path.display()),
        });
    }
    Ok(canonical)
}

/// Escapes `\` and `"` so a canonical directory path can be substituted safely inside a KiCad S-expression URI string.
fn escape_sexpr_string(raw: &str) -> String {
    let mut escaped = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => escaped.push_str("\\\\"),
            '"' => escaped.push_str("\\\""),
            other => escaped.push(other),
        }
    }
    escaped
}

/// Stages an isolated read-only copy of `pcb_path`, ALL sibling `*.kicad_sch` sheets (supporting
/// multi-sheet hierarchical designs), `{stem}.kicad_pro`, `{stem}.kicad_dru`, and `${KIPRJMOD}`-resolved
/// library tables inside `stage_dir` using symlink-rejecting bounded reads.
fn stage_readonly_pcb_copy(
    pcb_path: &Path,
    stage_dir: &Path,
    max_file_bytes: u64,
) -> KicadCompilerResult<PathBuf> {
    let filename = pcb_path
        .file_name()
        .ok_or_else(|| KicadCompilerError::InvalidInput {
            reason: format!("PCB path `{}` has no filename", pcb_path.display()),
        })?;
    let stem = pcb_path
        .file_stem()
        .and_then(|s| s.to_str())
        .ok_or_else(|| KicadCompilerError::InvalidInput {
            reason: format!("PCB path `{}` has no valid UTF-8 stem", pcb_path.display()),
        })?;
    let parent_dir = pcb_path
        .parent()
        .ok_or_else(|| KicadCompilerError::InvalidInput {
            reason: format!("PCB path `{}` has no parent directory", pcb_path.display()),
        })?;

    let pcb_bytes = read_bounded_regular_file(
        pcb_path,
        max_file_bytes,
        "read PCB for isolated read-only DRC copy",
    )?;
    let staged_pcb = atomic_write_private(stage_dir, Path::new(filename), &pcb_bytes)?;

    // Copy ALL regular non-symlink `*.kicad_sch` files in `parent_dir` so hierarchical sub-sheets
    // resolve cleanly under `pcb drc --schematic-parity`.
    let mut sibling_entries: Vec<PathBuf> = fs::read_dir(parent_dir)
        .map_err(|source| KicadCompilerError::Io {
            context: "scan PCB project directory for schematic sheets",
            source,
        })?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|source| KicadCompilerError::Io {
            context: "read PCB project directory entry",
            source,
        })?
        .into_iter()
        .map(|entry| entry.path())
        .collect();
    sibling_entries.sort();

    for entry_path in sibling_entries {
        let Some(entry_name) = entry_path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !entry_name.ends_with(".kicad_sch") {
            continue;
        }
        let meta = fs::symlink_metadata(&entry_path).map_err(|source| KicadCompilerError::Io {
            context: "inspect sibling schematic metadata",
            source,
        })?;
        if !meta.file_type().is_file() {
            continue;
        }
        let bytes = read_bounded_regular_file(
            &entry_path,
            max_file_bytes,
            "read sibling KiCad schematic for isolated DRC copy",
        )?;
        atomic_write_private(stage_dir, Path::new(entry_name), &bytes)?;
    }

    for ext in ["kicad_pro", "kicad_dru"] {
        let sibling_name = format!("{stem}.{ext}");
        let sibling_src = parent_dir.join(&sibling_name);
        if let Ok(meta) = fs::symlink_metadata(&sibling_src)
            && meta.file_type().is_file()
        {
            let bytes = read_bounded_regular_file(
                &sibling_src,
                max_file_bytes,
                "read sibling KiCad project file for isolated DRC copy",
            )?;
            atomic_write_private(stage_dir, Path::new(&sibling_name), &bytes)?;
        }
    }

    let parent_utf8 = parent_dir
        .to_str()
        .ok_or_else(|| KicadCompilerError::InvalidInput {
            reason: format!(
                "project directory path `{}` must be valid UTF-8 for library table resolution",
                parent_dir.display()
            ),
        })?;
    let escaped_parent = escape_sexpr_string(parent_utf8);
    for table_name in ["sym-lib-table", "fp-lib-table"] {
        let table_src = parent_dir.join(table_name);
        if let Ok(meta) = fs::symlink_metadata(&table_src)
            && meta.file_type().is_file()
        {
            let raw_bytes = read_bounded_regular_file(
                &table_src,
                max_file_bytes,
                "read KiCad library table for isolated DRC copy",
            )?;
            let text =
                String::from_utf8(raw_bytes).map_err(|_| KicadCompilerError::InvalidInput {
                    reason: format!(
                        "KiCad library table `{}` is not valid UTF-8",
                        table_src.display()
                    ),
                })?;
            // Resolve `${KIPRJMOD}` against the canonical source project directory so read-only
            // staged DRC finds custom symbols/footprints without copying large libraries.
            let rewritten = text.replace("${KIPRJMOD}", &escaped_parent);
            atomic_write_private(stage_dir, Path::new(table_name), rewritten.as_bytes())?;
        }
    }

    Ok(staged_pcb)
}

/// Validates and extracts a supported render output image extension (`png`, `jpg`, or `jpeg`).
fn validate_render_image_extension(output_image: &Path) -> KicadCompilerResult<&'static str> {
    match output_image
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("png") => Ok("png"),
        Some("jpg") => Ok("jpg"),
        Some("jpeg") => Ok("jpeg"),
        _ => Err(KicadCompilerError::InvalidInput {
            reason: format!(
                "unsupported render image extension for `{}`; expected .png, .jpg, or .jpeg",
                output_image.display()
            ),
        }),
    }
}

/// Staged Assembly and optional Schematic PDF bytes awaiting final atomic commit.
pub(crate) struct StagedPdfPayloads {
    /// Top assembly PDF bytes.
    pub top_bytes: Vec<u8>,
    /// Mirrored bottom assembly PDF bytes.
    pub bottom_bytes: Vec<u8>,
    /// Optional schematic PDF bytes.
    pub schematic_bytes: Option<Vec<u8>>,
}

/// Metadata describing a single-file staged `kicad-cli` export (`RULE-027`).
pub(crate) struct StagedExportSpec<'a> {
    /// Staging directory prefix passed to `StagedTempDir::create`.
    pub stage_prefix: &'a str,
    /// Leaf filename written by `kicad-cli -o` inside the staging directory.
    pub staged_filename: &'a str,
    /// Logical operation label used in diagnostics.
    pub operation: &'static str,
    /// Optional working directory for `kicad-cli`.
    pub working_dir: Option<&'a Path>,
    /// Maximum byte size permitted when reading back the staged artifact.
    pub max_bytes: u64,
}

impl KicadRunner {
    /// Runs a single-file `kicad-cli` export inside a `0o700` staging directory and returns the
    /// bounded non-empty output bytes (`RULE-027`).
    pub(crate) fn run_staged_file<F>(
        &self,
        spec: &StagedExportSpec<'_>,
        build_args: F,
    ) -> KicadCompilerResult<Vec<u8>>
    where
        F: FnOnce(&Path) -> Vec<OsString>,
    {
        let staged = self.create_staged_dir(spec.stage_prefix)?;
        let staged_rel = Path::new(spec.staged_filename);
        let staged_out = staged.path().join(staged_rel);
        let args = build_args(&staged_out);

        self.run_serialized(
            spec.operation,
            &args,
            spec.working_dir,
            &EXPORT_ALLOWED_EXIT_CODES,
        )?;
        self.read_staged_output_bytes_with_limit(
            staged.path(),
            staged_rel,
            spec.operation,
            spec.max_bytes,
        )
    }

    /// Validates `output_path` up front (rejecting `/tmp` & `/private/tmp`), runs a single-file
    /// staged export, and atomically commits the non-empty bytes to `output_path` (`RULE-027`).
    fn run_staged_export<F>(
        &self,
        spec: &StagedExportSpec<'_>,
        output_path: &Path,
        build_args: F,
    ) -> KicadCompilerResult<PathBuf>
    where
        F: FnOnce(&Path) -> Vec<OsString>,
    {
        let _ = split_target_output_path(output_path)?;
        let bytes = self.run_staged_file(spec, build_args)?;
        self.commit_output_file(output_path, &bytes)
    }

    /// Runs `kicad-cli sch erc` and parses structured JSON strictly from `-o <staged.json>`,
    /// cleanly handling exit code `5` (violations present) and ignoring stderr noise.
    pub fn run_sch_erc(&self, sch_path: &Path) -> KicadCompilerResult<ErcReport> {
        let canonical_sch = ensure_input_file(sch_path, "schematic file")?;
        let staged = self.create_staged_dir("kicad-erc")?;
        let report_filename = Path::new("erc-report.json");
        let report_path = staged.path().join(report_filename);
        let args = build_sch_erc_args(&canonical_sch, &report_path);

        self.run_serialized(
            "sch erc",
            &args,
            canonical_sch.parent(),
            &CHECK_ALLOWED_EXIT_CODES,
        )?;
        self.read_staged_json(staged.path(), report_filename, "sch erc")
    }

    /// Exports a KiCad S-expression netlist from `sch_path` and commits it atomically to `output_net`.
    pub fn export_sch_netlist(
        &self,
        sch_path: &Path,
        output_net: &Path,
    ) -> KicadCompilerResult<PathBuf> {
        let canonical_sch = ensure_input_file(sch_path, "schematic file")?;
        self.run_staged_export(
            &StagedExportSpec {
                stage_prefix: "kicad-netlist",
                staged_filename: "netlist.net",
                operation: "sch export netlist",
                working_dir: canonical_sch.parent(),
                max_bytes: self.config().max_report_bytes,
            },
            output_net,
            |out| build_sch_netlist_args(&canonical_sch, out),
        )
    }

    /// Runs `kicad-cli pcb drc --refill-zones [--save-board] --schematic-parity --all-track-errors
    /// --severity-all --format json --units mm`.
    ///
    /// When `save_board == false`, runs on an isolated staged copy (including all sibling
    /// `*.kicad_sch` sub-sheets) so workspace files remain untouched and returns `refilled_board: None`.
    /// When `save_board == true`, refills and saves `pcb_path` and returns `refilled_board: Some(RefilledBoard)`
    /// bound to the saved board's SHA-256 digest.
    pub fn run_pcb_drc(
        &self,
        pcb_path: &Path,
        save_board: bool,
    ) -> KicadCompilerResult<DrcRunOutput> {
        let canonical_pcb = ensure_input_file(pcb_path, "PCB file")?;
        let staged = self.create_staged_dir("kicad-drc")?;
        let report_filename = Path::new("drc-report.json");
        let report_path = staged.path().join(report_filename);

        let target_pcb = if save_board {
            canonical_pcb.clone()
        } else {
            let copy_dir = ensure_private_dir(&staged.path().join("readonly-board"))?;
            stage_readonly_pcb_copy(&canonical_pcb, &copy_dir, self.config().max_artifact_bytes)?
        };

        let args = build_pcb_drc_args(&target_pcb, &report_path, save_board);
        let output = self.run_serialized(
            "pcb drc",
            &args,
            target_pcb.parent(),
            &CHECK_ALLOWED_EXIT_CODES,
        )?;
        let report: DrcReport = self.read_staged_json(staged.path(), report_filename, "pcb drc")?;

        let refilled_board = if save_board {
            let saved_bytes = read_bounded_regular_file(
                &canonical_pcb,
                self.config().max_artifact_bytes,
                "hash saved zone-refilled PCB",
            )?;
            Some(RefilledBoard {
                pcb_path: canonical_pcb,
                pcb_sha256: compute_sha256(&saved_bytes),
                drc_report: report.clone(),
            })
        } else {
            None
        };

        let exit_code = require_exit_code("pcb drc", &output)?;
        Ok(DrcRunOutput {
            report,
            refilled_board,
            exit_code,
        })
    }

    /// Convenience wrapper running `pcb drc --refill-zones --save-board` and returning the
    /// [`RefilledBoard`] witness required by 3D, render, and CAM exports.
    pub fn refill_board_for_export(&self, pcb_path: &Path) -> KicadCompilerResult<RefilledBoard> {
        let canonical_pcb = ensure_input_file(pcb_path, "PCB file")?;
        let staged = self.create_staged_dir("kicad-drc")?;
        let report_filename = Path::new("drc-report.json");
        let report_path = staged.path().join(report_filename);
        let args = build_pcb_drc_args(&canonical_pcb, &report_path, true);

        self.run_serialized(
            "pcb drc",
            &args,
            canonical_pcb.parent(),
            &CHECK_ALLOWED_EXIT_CODES,
        )?;
        let report: DrcReport = self.read_staged_json(staged.path(), report_filename, "pcb drc")?;
        let saved_bytes = read_bounded_regular_file(
            &canonical_pcb,
            self.config().max_artifact_bytes,
            "hash saved zone-refilled PCB",
        )?;

        Ok(RefilledBoard {
            pcb_path: canonical_pcb,
            pcb_sha256: compute_sha256(&saved_bytes),
            drc_report: report,
        })
    }

    /// Exports raw `--no-protel-ext` Gerbers and Excellon drill files into private staging first,
    /// then commits each non-empty artifact atomically into `gerber_dir` / `drill_dir` (rejecting
    /// `/tmp` and `/private/tmp` destinations before creating directories).
    pub fn export_gerbers_and_drill(
        &self,
        board: &RefilledBoard,
        gerber_dir: &Path,
        drill_dir: &Path,
    ) -> KicadCompilerResult<GerbersAndDrillOutput> {
        board.verify_fresh(self.config().max_artifact_bytes)?;
        reject_forbidden_system_temp_dir(gerber_dir)?;
        reject_forbidden_system_temp_dir(drill_dir)?;

        let staged = self.create_staged_dir("kicad-gerbers-drill")?;
        let staged_gerbers = ensure_private_dir(&staged.path().join("gerbers"))?;
        let staged_drills = ensure_private_dir(&staged.path().join("drills"))?;

        let gerber_args = build_export_gerbers_args(board.pcb_path(), &staged_gerbers);
        self.run_serialized(
            "pcb export gerbers",
            &gerber_args,
            board.pcb_path().parent(),
            &EXPORT_ALLOWED_EXIT_CODES,
        )?;

        let drill_args = build_export_drill_args(board.pcb_path(), &staged_drills);
        self.run_serialized(
            "pcb export drill",
            &drill_args,
            board.pcb_path().parent(),
            &EXPORT_ALLOWED_EXIT_CODES,
        )?;

        let canonical_gerber_dir = ensure_private_dir(gerber_dir)?;
        let canonical_drill_dir = ensure_private_dir(drill_dir)?;

        commit_staged_dir_files(
            &staged_gerbers,
            &canonical_gerber_dir,
            self.config().max_artifact_bytes,
        )?;
        let committed_drills = commit_staged_dir_files(
            &staged_drills,
            &canonical_drill_dir,
            self.config().max_artifact_bytes,
        )?;

        let drill_report_path = committed_drills.into_iter().find(|path| {
            path.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|name| name.to_ascii_lowercase().ends_with("-drl_rpt.txt"))
        });

        Ok(GerbersAndDrillOutput {
            gerber_dir: canonical_gerber_dir,
            drill_dir: canonical_drill_dir,
            drill_report_path,
        })
    }

    /// Exports raw millimeter CSV position data (`--units mm`, omitting `--smd-only`) for a [`RefilledBoard`].
    pub fn export_pos_raw(
        &self,
        board: &RefilledBoard,
        output_csv: &Path,
    ) -> KicadCompilerResult<PathBuf> {
        board.verify_fresh(self.config().max_artifact_bytes)?;
        self.run_staged_export(
            &StagedExportSpec {
                stage_prefix: "kicad-pos",
                staged_filename: "pos-raw.csv",
                operation: "pcb export pos",
                working_dir: board.pcb_path().parent(),
                max_bytes: self.config().max_report_bytes,
            },
            output_csv,
            |out| build_export_pos_args(board.pcb_path(), out),
        )
    }

    /// Exports a raw CSV BOM from `sch_path` using `options`.
    pub fn export_bom_raw(
        &self,
        sch_path: &Path,
        output_csv: &Path,
        options: &BomExportOptions,
    ) -> KicadCompilerResult<PathBuf> {
        let canonical_sch = ensure_input_file(sch_path, "schematic file")?;
        self.run_staged_export(
            &StagedExportSpec {
                stage_prefix: "kicad-bom",
                staged_filename: "bom-raw.csv",
                operation: "sch export bom",
                working_dir: canonical_sch.parent(),
                max_bytes: self.config().max_report_bytes,
            },
            output_csv,
            |out| build_export_bom_args(&canonical_sch, out, options),
        )
    }

    /// Generates Top/Bottom Assembly PDFs (and optional Schematic PDF) into memory from a `0o700`
    /// staging directory without touching any caller destination directory (`PROG-064`).
    pub(crate) fn stage_pdfs(
        &self,
        board: &RefilledBoard,
        canonical_sch: Option<&Path>,
    ) -> KicadCompilerResult<StagedPdfPayloads> {
        let max_bytes = self.config().max_artifact_bytes;
        let top_bytes = self.run_staged_file(
            &StagedExportSpec {
                stage_prefix: "kicad-pdf-top",
                staged_filename: "assembly-top.pdf",
                operation: "pcb export pdf (top)",
                working_dir: board.pcb_path().parent(),
                max_bytes,
            },
            |out| build_export_pcb_assembly_pdf_args(board.pcb_path(), out, AssemblySide::Top),
        )?;
        let bottom_bytes = self.run_staged_file(
            &StagedExportSpec {
                stage_prefix: "kicad-pdf-bottom",
                staged_filename: "assembly-bottom.pdf",
                operation: "pcb export pdf (bottom)",
                working_dir: board.pcb_path().parent(),
                max_bytes,
            },
            |out| build_export_pcb_assembly_pdf_args(board.pcb_path(), out, AssemblySide::Bottom),
        )?;
        let schematic_bytes = match canonical_sch {
            Some(sch) => Some(self.run_staged_file(
                &StagedExportSpec {
                    stage_prefix: "kicad-pdf-sch",
                    staged_filename: "schematic.pdf",
                    operation: "sch export pdf",
                    working_dir: sch.parent(),
                    max_bytes,
                },
                |out| build_export_sch_pdf_args(sch, out),
            )?),
            None => None,
        };
        Ok(StagedPdfPayloads {
            top_bytes,
            bottom_bytes,
            schematic_bytes,
        })
    }

    /// Exports Top and mirrored Bottom Assembly PDFs (plus optional Schematic PDF) for a [`RefilledBoard`].
    /// Validates all inputs and stages every PDF before creating or committing into `out_dir`.
    pub fn export_pdfs(
        &self,
        board: &RefilledBoard,
        sch_path: Option<&Path>,
        out_dir: &Path,
        prefix: &str,
    ) -> KicadCompilerResult<ExportedPdfs> {
        validate_prefix(prefix)?;
        board.verify_fresh(self.config().max_artifact_bytes)?;
        reject_forbidden_system_temp_dir(out_dir)?;
        let canonical_sch = match sch_path {
            Some(sch) => Some(ensure_input_file(sch, "schematic file")?),
            None => None,
        };

        let payloads = self.stage_pdfs(board, canonical_sch.as_deref())?;
        let canonical_out = ensure_private_dir(out_dir)?;

        let assembly_top = atomic_write_private(
            &canonical_out,
            format!("{prefix}-Assembly-Top.pdf"),
            &payloads.top_bytes,
        )?;
        let assembly_bottom = atomic_write_private(
            &canonical_out,
            format!("{prefix}-Assembly-Bottom.pdf"),
            &payloads.bottom_bytes,
        )?;
        let schematic = match payloads.schematic_bytes {
            Some(bytes) => Some(atomic_write_private(
                &canonical_out,
                format!("{prefix}-Schematic.pdf"),
                &bytes,
            )?),
            None => None,
        };

        Ok(ExportedPdfs {
            assembly_top,
            assembly_bottom,
            schematic,
        })
    }

    /// Exports a 3D STEP model from a [`RefilledBoard`] and commits it atomically to `output_step`.
    pub fn export_step(
        &self,
        board: &RefilledBoard,
        output_step: &Path,
    ) -> KicadCompilerResult<PathBuf> {
        board.verify_fresh(self.config().max_artifact_bytes)?;
        self.run_staged_export(
            &StagedExportSpec {
                stage_prefix: "kicad-step",
                staged_filename: "board.step",
                operation: "pcb export step",
                working_dir: board.pcb_path().parent(),
                max_bytes: self.config().max_artifact_bytes,
            },
            output_step,
            |out| build_export_step_args(board.pcb_path(), out),
        )
    }

    /// Exports a 3D GLB model from a [`RefilledBoard`] and commits it atomically to `output_glb`.
    pub fn export_glb(
        &self,
        board: &RefilledBoard,
        output_glb: &Path,
    ) -> KicadCompilerResult<PathBuf> {
        board.verify_fresh(self.config().max_artifact_bytes)?;
        self.run_staged_export(
            &StagedExportSpec {
                stage_prefix: "kicad-glb",
                staged_filename: "board.glb",
                operation: "pcb export glb",
                working_dir: board.pcb_path().parent(),
                max_bytes: self.config().max_artifact_bytes,
            },
            output_glb,
            |out| build_export_glb_args(board.pcb_path(), out),
        )
    }

    /// Renders a 3D PNG/JPEG image from a [`RefilledBoard`] and commits it atomically to `output_image`.
    pub fn render_board(
        &self,
        board: &RefilledBoard,
        output_image: &Path,
        options: &RenderBoardOptions,
    ) -> KicadCompilerResult<PathBuf> {
        options.validate()?;
        let ext = validate_render_image_extension(output_image)?;
        board.verify_fresh(self.config().max_artifact_bytes)?;
        let staged_filename = format!("render.{ext}");
        self.run_staged_export(
            &StagedExportSpec {
                stage_prefix: "kicad-render",
                staged_filename: &staged_filename,
                operation: "pcb render",
                working_dir: board.pcb_path().parent(),
                max_bytes: self.config().max_artifact_bytes,
            },
            output_image,
            |out| build_render_board_args(board.pcb_path(), out, options),
        )
    }

    /// Exports structured JSON board statistics from `-o <staged.json>`.
    pub fn export_stats(&self, pcb_path: &Path) -> KicadCompilerResult<BoardStatsReport> {
        let canonical_pcb = ensure_input_file(pcb_path, "PCB file")?;
        let staged = self.create_staged_dir("kicad-stats")?;
        let staged_name = Path::new("board-stats.json");
        let staged_out = staged.path().join(staged_name);
        let args = build_export_stats_args(&canonical_pcb, &staged_out);

        self.run_serialized(
            "pcb export stats",
            &args,
            canonical_pcb.parent(),
            &EXPORT_ALLOWED_EXIT_CODES,
        )?;
        let raw: serde_json::Value =
            self.read_staged_json(staged.path(), staged_name, "pcb export stats")?;
        Ok(BoardStatsReport { raw })
    }

    /// Exports an IPC-D-356 netlist file and commits it atomically to `output_d356`.
    pub fn export_ipcd356(
        &self,
        pcb_path: &Path,
        output_d356: &Path,
    ) -> KicadCompilerResult<PathBuf> {
        let canonical_pcb = ensure_input_file(pcb_path, "PCB file")?;
        self.run_staged_export(
            &StagedExportSpec {
                stage_prefix: "kicad-ipcd356",
                staged_filename: "board.d356",
                operation: "pcb export ipcd356",
                working_dir: canonical_pcb.parent(),
                max_bytes: self.config().max_report_bytes,
            },
            output_d356,
            |out| build_export_ipcd356_args(&canonical_pcb, out),
        )
    }

    /// Executes a KiCad 10 `.kicad_jobset` pipeline against a `.kicad_pro` project file.
    pub fn run_jobset(
        &self,
        project_path: &Path,
        jobset_path: &Path,
        options: &JobsetRunOptions,
    ) -> KicadCompilerResult<JobsetRunOutput> {
        options.validate()?;
        for (path, expected_ext, label) in [
            (project_path, "kicad_pro", "KiCad project file"),
            (jobset_path, "kicad_jobset", "KiCad jobset file"),
        ] {
            let meta = fs::symlink_metadata(path).map_err(|err| {
                if err.kind() == ErrorKind::NotFound {
                    KicadCompilerError::InvalidInput {
                        reason: format!("{label} does not exist: `{}`", path.display()),
                    }
                } else {
                    KicadCompilerError::Io {
                        context: "inspect KiCad jobset input",
                        source: err,
                    }
                }
            })?;
            if meta.file_type().is_symlink() {
                return Err(KicadCompilerError::InvalidInput {
                    reason: format!("{label} must not be a symlink: `{}`", path.display()),
                });
            }
            let ext_ok = path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case(expected_ext));
            if !ext_ok {
                return Err(KicadCompilerError::InvalidInput {
                    reason: format!(
                        "{label} `{}` must have `.{expected_ext}` extension",
                        path.display()
                    ),
                });
            }
        }

        let canonical_project = ensure_input_file(project_path, "KiCad project file")?;
        let canonical_jobset = ensure_input_file(jobset_path, "KiCad jobset file")?;
        let args = build_jobset_run_args(&canonical_project, &canonical_jobset, options);
        let output = self.run_serialized(
            "jobset run",
            &args,
            canonical_project.parent(),
            &EXPORT_ALLOWED_EXIT_CODES,
        )?;
        Ok(JobsetRunOutput {
            project_path: canonical_project,
            jobset_path: canonical_jobset,
            output_name: options.output_name.clone(),
            stop_on_error: options.stop_on_error,
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }
}

/// Deterministically reads every regular non-symlink file in `staged_dir` (sorted by name) and
/// commits it atomically into `target_dir`, returning the sorted committed paths.
fn commit_staged_dir_files(
    staged_dir: &Path,
    target_dir: &Path,
    max_file_bytes: u64,
) -> KicadCompilerResult<Vec<PathBuf>> {
    let mut entries: Vec<PathBuf> = fs::read_dir(staged_dir)
        .map_err(|source| KicadCompilerError::Io {
            context: "scan staged CAM directory",
            source,
        })?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|source| KicadCompilerError::Io {
            context: "read staged CAM directory entry",
            source,
        })?
        .into_iter()
        .map(|entry| entry.path())
        .collect();
    entries.sort();

    let mut committed = Vec::new();
    for path in entries {
        let meta = fs::symlink_metadata(&path).map_err(|source| KicadCompilerError::Io {
            context: "inspect staged CAM file metadata",
            source,
        })?;
        if !meta.file_type().is_file() {
            continue;
        }
        let Some(filename) = path.file_name() else {
            continue;
        };
        let bytes = read_bounded_regular_file(&path, max_file_bytes, "read staged CAM file")?;
        committed.push(atomic_write_private(
            target_dir,
            Path::new(filename),
            &bytes,
        )?);
    }
    Ok(committed)
}

/// Validates that a release filename prefix is a non-empty safe single path fragment.
pub(crate) fn validate_prefix(prefix: &str) -> KicadCompilerResult<()> {
    if prefix.is_empty()
        || prefix == "."
        || prefix == ".."
        || prefix.contains(['/', '\\'])
        || prefix.chars().any(char::is_control)
    {
        return Err(KicadCompilerError::InvalidInput {
            reason: format!("invalid output filename prefix `{prefix}`"),
        });
    }
    Ok(())
}

/// Extracts a concrete process exit code, failing closed when the process was terminated by signal.
fn require_exit_code(operation: &'static str, output: &ProcessOutput) -> KicadCompilerResult<i32> {
    output
        .exit_code
        .ok_or_else(|| KicadCompilerError::CommandFailed {
            operation,
            exit_code: None,
            signal: output.signal,
            stderr_excerpt: extract_diagnostic_excerpt(&output.stderr, &output.stdout),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn require_exit_code_fails_closed_on_signal_termination() {
        let output = ProcessOutput {
            exit_code: None,
            signal: Some(9),
            stdout: Vec::new(),
            stderr: b"killed by signal".to_vec(),
            duration: std::time::Duration::from_millis(10),
        };
        let err = require_exit_code("pcb drc", &output);
        assert!(matches!(
            err,
            Err(KicadCompilerError::CommandFailed {
                operation: "pcb drc",
                exit_code: None,
                signal: Some(9),
                ..
            })
        ));
    }

    #[test]
    fn require_exit_code_returns_numeric_exit_status() {
        let output = ProcessOutput {
            exit_code: Some(5),
            signal: None,
            stdout: Vec::new(),
            stderr: Vec::new(),
            duration: std::time::Duration::from_millis(10),
        };
        assert!(matches!(require_exit_code("pcb drc", &output), Ok(5)));
    }
}

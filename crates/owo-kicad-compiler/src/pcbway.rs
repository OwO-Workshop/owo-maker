//! Deterministic PCBWay 4-layer Black & Gold CAM normalizer, Gerber ZIP assembler, and Hybrid-preserving CPL filter.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use owo_cad_fs::{atomic_write_private, ensure_private_dir};
use serde::{Deserialize, Serialize};

use crate::error::{KicadCompilerError, KicadCompilerResult};
use crate::ops::{
    RefilledBoard, StagedExportSpec, build_export_pos_args, ensure_input_file, validate_prefix,
};
use crate::runner::{
    DEFAULT_MAX_ARTIFACT_BYTES, KicadRunner, read_bounded_regular_file,
    reject_forbidden_system_temp_dir,
};
use crate::zip::{ZipEntry, build_deterministic_flat_zip};

/// Required PCBWay 4-layer Gerber extensions verified before assembling the release ZIP.
const REQUIRED_PCBWAY_GERBER_EXTENSIONS: [&str; 10] = [
    ".GTL", ".GL2", ".GL3", ".GBL", ".GTS", ".GBS", ".GTO", ".GBO", ".GTP", ".GKO",
];
/// KiCad `--no-protel-ext` Gerber filename stem suffixes mapped to PCBWay RS-274X extensions.
const KICAD_GERBER_LAYER_SUFFIXES: [(&str, &str); 13] = [
    ("-f_cu", ".GTL"),
    ("-in1_cu", ".GL2"),
    ("-in2_cu", ".GL3"),
    ("-b_cu", ".GBL"),
    ("-f_mask", ".GTS"),
    ("-b_mask", ".GBS"),
    ("-f_silkscreen", ".GTO"),
    ("-f_silks", ".GTO"),
    ("-b_silkscreen", ".GBO"),
    ("-b_silks", ".GBO"),
    ("-f_paste", ".GTP"),
    ("-b_paste", ".GBP"),
    ("-edge_cuts", ".GKO"),
];

/// Expected dimensional unit kind for CPL numeric columns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CplUnitKind {
    /// Linear millimeter coordinate (`Mid X`, `Mid Y`).
    Millimeters,
    /// Angular degree rotation (`Rotation`).
    Degrees,
}

/// Component mount classification used by the BOM-driven CPL filter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum BomMountType {
    /// Surface-mount device included in PCBA pick-and-place CPL.
    Smt,
    /// Hybrid paste-in-hole / SMD+THT device (e.g., `GCT USB4105-GF-A`) included in PCBA CPL.
    Hybrid,
    /// Through-hole-only component excluded from pick-and-place CPL.
    Tht,
    /// Do-not-populate entry excluded from pick-and-place CPL.
    Dnp,
    /// Mechanical hardware / mounting hole excluded from pick-and-place CPL.
    Mechanical,
    /// Optical alignment fiducial excluded from pick-and-place CPL.
    Fiducial,
}

impl BomMountType {
    /// Returns `true` ONLY for `{SMT, Hybrid}` mount types that belong in the PCBWay CPL.
    pub const fn is_cpl_populated(self) -> bool {
        matches!(self, Self::Smt | Self::Hybrid)
    }

    /// Returns the canonical PCBWay BOM `Type` column string.
    pub const fn as_bom_str(self) -> &'static str {
        match self {
            Self::Smt => "SMT",
            Self::Hybrid => "Hybrid",
            Self::Tht => "THT",
            Self::Dnp => "DNP",
            Self::Mechanical => "Mechanical",
            Self::Fiducial => "Fiducial",
        }
    }
}

/// Structured BOM row driving PCBWay BOM emission and Hybrid-preserving CPL filtering.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BomRow {
    /// Sequential 1-based line number.
    pub line_number: usize,
    /// Reference designators on this BOM line (e.g., `["R1", "R2"]`).
    pub designators: Vec<String>,
    /// Verified Tier-1 component manufacturer.
    pub manufacturer: String,
    /// Exact orderable Manufacturer Part Number.
    pub mpn: String,
    /// Plain-English description (including value/tolerance/voltage/dielectric for passives).
    pub description: String,
    /// Standard package / footprint identifier.
    pub package: String,
    /// Mount type governing CPL inclusion (`SMT` / `Hybrid` only).
    pub mount_type: BomMountType,
    /// Preferred component distributor(s) (e.g., `"DigiKey / LCSC"`; may be empty for unpopulated rows).
    pub supplier: String,
    /// Distributor part number(s) (e.g., `"C25804 / 311-10.0KHRCT-ND"`; may be empty for unpopulated rows).
    pub supplier_pn: String,
    /// Explicit Do-Not-Populate flag.
    pub dnp: bool,
    /// Optional remarks (e.g., `DNP` or approved alternates).
    pub remarks: String,
}

impl BomRow {
    /// Returns `true` when this BOM row is effectively Do-Not-Populate by flag, mount type, or remarks.
    fn is_effectively_dnp(&self) -> bool {
        let remarks_lower = self.remarks.to_ascii_lowercase();
        self.dnp
            || matches!(self.mount_type, BomMountType::Dnp)
            || remarks_lower.contains("dnp")
            || remarks_lower.contains("do not populate")
    }

    /// Returns `true` when this BOM row is unpopulated (`DNP`, `Mechanical`, or `Fiducial`),
    /// matching `validate_pcbway_package.py` where `Supplier` and `Supplier PN` may be blank.
    fn is_unpopulated(&self) -> bool {
        self.is_effectively_dnp()
            || matches!(
                self.mount_type,
                BomMountType::Dnp | BomMountType::Mechanical | BomMountType::Fiducial
            )
    }
}

/// Normalized millimeter Pick-and-Place row in PCBWay CPL format.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CplRow {
    /// Reference designator matching BOM and silkscreen character-for-character.
    pub designator: String,
    /// Geometric component center X in millimeters.
    pub mid_x_mm: String,
    /// Geometric component center Y in millimeters.
    pub mid_y_mm: String,
    /// Normalized board face (`"Top"` or `"Bottom"`).
    pub layer: String,
    /// Normalized CCW rotation angle in degrees.
    pub rotation_deg: String,
}

/// Specification for generating locked Black & Gold `FAB-NOTES.txt`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FabNotesSpec {
    /// Board title header line.
    pub board_title: String,
    /// Revision identifier (e.g., `"V3-EVT1"`).
    pub revision: String,
    /// Finished board outline dimensions text (e.g., `"70.0 x 48.0 mm"`).
    pub dimensions_mm: String,
    /// Optional RF keepout note.
    pub rf_keepout_note: Option<String>,
    /// Optional release hold banner prepended verbatim to `FAB-NOTES.txt` (e.g., Gate 1 `#22` prototype hold).
    #[serde(default)]
    pub hold_banner: Option<String>,
}

impl FabNotesSpec {
    /// Canonical `FAB-NOTES.txt` specification for the OwO Terminal S1-Audio (`V3`) motherboard.
    pub fn owo_terminal_v3(revision: impl Into<String>) -> Self {
        Self {
            board_title: "OWO TERMINAL S1-AUDIO (V3) SINGLE MOTHERBOARD".to_owned(),
            revision: revision.into(),
            dimensions_mm: "70.0 x 48.0 mm".to_owned(),
            rf_keepout_note: Some(
                "Maintain 9.5 x 23.0 mm 4-layer zero-copper keepout at -X ESP32-S3 antenna edge."
                    .to_owned(),
            ),
            hold_banner: None,
        }
    }

    /// Canonical `FAB-NOTES.txt` specification for the OwO Pad 4-layer PCB.
    pub fn owo_pad_v1(revision: impl Into<String>) -> Self {
        Self {
            board_title: "OWO PAD 2X1 COMPANION KEYPAD PCB".to_owned(),
            revision: revision.into(),
            dimensions_mm: "72.0 x 34.5 mm".to_owned(),
            rf_keepout_note: None,
            hold_banner: None,
        }
    }
}

/// Normalized PCBWay Gerber or drill file ready for flat ZIP packaging.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedGerberFile {
    /// Normalized PCBWay filename (e.g., `owo-mobo-v3.GL2`).
    pub filename: String,
    /// Non-empty file payload bytes.
    pub bytes: Vec<u8>,
}

/// Request parameters for [`KicadRunner::export_pcbway_cam`].
#[derive(Debug, Clone)]
pub struct PcbWayCamRequest {
    /// Filename prefix for release outputs (e.g., `"owo-mobo-v3"`).
    pub prefix: String,
    /// Target `01-pcb-pcba/` output directory.
    pub output_dir: PathBuf,
    /// Locked Black & Gold fabrication notes specification.
    pub fab_notes: FabNotesSpec,
    /// Canonical BOM rows used to emit BOM CSV and drive Hybrid-preserving CPL filtering.
    pub bom_rows: Vec<BomRow>,
    /// Optional schematic path to also export a vector schematic PDF.
    pub sch_path: Option<PathBuf>,
}

/// Complete set of PCBWay CAM deliverables emitted by [`KicadRunner::export_pcbway_cam`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PcbWayCamOutput {
    /// Flat sorted Gerber + drill + `FAB-NOTES.txt` archive path.
    pub gerber_zip_path: PathBuf,
    /// Standalone `FAB-NOTES.txt` path (byte-identical to archive copy).
    pub fab_notes_path: PathBuf,
    /// Normalized PCBWay BOM CSV path.
    pub bom_csv_path: PathBuf,
    /// Normalized Hybrid-preserving mm CPL CSV path.
    pub cpl_csv_path: PathBuf,
    /// Top Assembly PDF path.
    pub assembly_top_pdf_path: PathBuf,
    /// Bottom Assembly PDF path.
    pub assembly_bottom_pdf_path: PathBuf,
    /// Optional schematic PDF path.
    pub schematic_pdf_path: Option<PathBuf>,
    /// Sorted entry names stored inside the flat Gerber ZIP.
    pub zip_entries: Vec<String>,
    /// Normalized CPL rows verified 1:1 against BOM SMT + Hybrid designators.
    pub cpl_rows: Vec<CplRow>,
}

/// Maps a KiCad `--no-protel-ext` Gerber or Excellon drill filename to its exact PCBWay filename.
///
/// Recognizes KiCad 10 layer tokens (`F_Cu` -> `.GTL`, `In1_Cu` -> `.GL2`, `In2_Cu` -> `.GL3`,
/// `B_Cu` -> `.GBL`, `F_Mask` -> `.GTS`, `B_Mask` -> `.GBS`, `F_Silkscreen` -> `.GTO`,
/// `B_Silkscreen` -> `.GBO`, `F_Paste` -> `.GTP`, `B_Paste` -> `.GBP`, `Edge_Cuts` -> `.GKO`)
/// and separate Excellon drill files (`*-PTH.drl` -> `<prefix>-PTH.DRL`, `*-NPTH.drl` -> `<prefix>-NPTH.DRL`).
pub fn map_gerber_filename_to_pcbway(raw_filename: &str, prefix: &str) -> Option<String> {
    let lower = raw_filename.to_ascii_lowercase();

    if lower.ends_with("-npth.drl") {
        return Some(format!("{prefix}-NPTH.DRL"));
    }
    if lower.ends_with("-pth.drl") {
        return Some(format!("{prefix}-PTH.DRL"));
    }
    if lower.ends_with(".drl") {
        return Some(format!("{prefix}.DRL"));
    }

    let stem = raw_filename.rsplit_once('.').and_then(|(stem, ext)| {
        if ext.eq_ignore_ascii_case("gbr") {
            Some(stem)
        } else {
            None
        }
    })?;
    let stem_lower = stem.to_ascii_lowercase();

    KICAD_GERBER_LAYER_SUFFIXES
        .iter()
        .find_map(|(suffix, target_ext)| {
            stem_lower
                .ends_with(suffix)
                .then(|| format!("{prefix}{target_ext}"))
        })
}

/// Normalizes all Gerber and Excellon drill files in `gerber_dir` and `drill_dir` into
/// deterministically sorted PCBWay filenames using symlink-rejecting bounded reads, verifying all
/// required 4-layer Gerbers, outline, and at least one non-empty drill file are present.
pub fn normalize_gerber_and_drill_dir(
    gerber_dir: &Path,
    drill_dir: &Path,
    prefix: &str,
) -> KicadCompilerResult<Vec<NormalizedGerberFile>> {
    validate_prefix(prefix)?;
    let canonical_gerber =
        fs::canonicalize(gerber_dir).map_err(|source| KicadCompilerError::Io {
            context: "canonicalize Gerber directory",
            source,
        })?;
    let canonical_drill = fs::canonicalize(drill_dir).map_err(|source| KicadCompilerError::Io {
        context: "canonicalize Excellon drill directory",
        source,
    })?;

    // Avoid double-scanning files if caller placed Gerbers and drills in the same directory.
    let mut dirs_to_scan = vec![(canonical_gerber.as_path(), "scan raw Gerber directory")];
    if canonical_drill != canonical_gerber {
        dirs_to_scan.push((
            canonical_drill.as_path(),
            "scan raw Excellon drill directory",
        ));
    }

    let mut normalized: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for (dir, context) in dirs_to_scan {
        let mut entry_paths: Vec<PathBuf> = fs::read_dir(dir)
            .map_err(|source| KicadCompilerError::Io { context, source })?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|source| KicadCompilerError::Io {
                context: "read CAM staging directory entry",
                source,
            })?
            .into_iter()
            .map(|entry| entry.path())
            .collect();
        entry_paths.sort();

        for path in entry_paths {
            let Some(raw_name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let Some(mapped_name) = map_gerber_filename_to_pcbway(raw_name, prefix) else {
                continue;
            };
            let bytes = read_bounded_regular_file(
                &path,
                DEFAULT_MAX_ARTIFACT_BYTES,
                "read raw Gerber or drill file",
            )?;
            if bytes.is_empty() {
                // Skip optional zero-byte NPTH files cleanly, fail closed on empty required layers.
                if mapped_name.ends_with("-NPTH.DRL") {
                    continue;
                }
                return Err(KicadCompilerError::CamNormalization {
                    reason: format!("empty CAM artifact `{raw_name}` mapped to `{mapped_name}`"),
                });
            }
            if normalized.insert(mapped_name.clone(), bytes).is_some() {
                return Err(KicadCompilerError::CamNormalization {
                    reason: format!("duplicate normalized PCBWay CAM file `{mapped_name}`"),
                });
            }
        }
    }

    let missing_layers: Vec<&str> = REQUIRED_PCBWAY_GERBER_EXTENSIONS
        .iter()
        .copied()
        .filter(|ext| !normalized.keys().any(|name| name.ends_with(ext)))
        .collect();
    if !missing_layers.is_empty() {
        return Err(KicadCompilerError::CamNormalization {
            reason: format!("missing required PCBWay Gerber layers: {missing_layers:?}"),
        });
    }

    let has_drill = normalized.keys().any(|name| name.ends_with(".DRL"));
    if !has_drill {
        return Err(KicadCompilerError::CamNormalization {
            reason: "missing required Excellon drill file (.DRL)".to_owned(),
        });
    }

    Ok(normalized
        .into_iter()
        .map(|(filename, bytes)| NormalizedGerberFile { filename, bytes })
        .collect())
}

/// Renders deterministic Black & Gold `FAB-NOTES.txt` text locking Matte Black LPI solder mask,
/// ENIG `2U"` immersion gold surface finish, and White silkscreen (`ADR-0005` / `ADR-0011`),
/// prepending `spec.hold_banner` verbatim when configured.
pub fn render_fab_notes(spec: &FabNotesSpec) -> String {
    let banner_prefix = match &spec.hold_banner {
        Some(banner) if !banner.trim().is_empty() => format!("{}\n\n", banner.trim_end()),
        _ => String::new(),
    };
    let rf_line = match &spec.rf_keepout_note {
        Some(note) => format!("   - RF Keepout: {note}\n"),
        None => String::new(),
    };
    format!(
        "\
{banner_prefix}{title} — FABRICATION & ASSEMBLY NOTES
Revision: {rev} (Locked ADR-0011 / ADR-0012 / ADR-0014)

1. BOARD STACKUP & DIMENSIONS
   - Dimensions: {dims}
   - Layers: 4-Layer FR-4 (TG150+)
   - Finished Thickness: 1.6 mm (+/-10%)
   - Stackup: L1 (Top Signal/USB) / L2 (Solid GND) / L3 (Power/Signal) / L4 (Bottom Signal/GND)
   - Copper Weight: 1 oz outer layers, 0.5 oz (or 1 oz) inner layers
{rf_line}
2. CONTROLLED IMPEDANCE
   - 90 Ohm (+/-10%) differential impedance on L1 USB 2.0 D+/D- pairs referenced to L2 GND.
   - PCBWay CAM is authorized to adjust USB diff trace width/gap slightly per production prepreg stackup to hit 90 Ohm +/-10%.

3. SURFACE FINISH, MASK & SILKSCREEN
   - Surface Finish: ENIG (2U\" Gold), Lead-Free RoHS — DO NOT SUBSTITUTE HASL.
   - Solder Mask: Matte Black LPI (top & bottom, >=0.127 mm / 5 mil minimum dam) — DO NOT SUBSTITUTE GREEN.
   - Silkscreen: White (top & bottom).
   - Order Number: Remove PCBWay order number (or place on Bottom silkscreen outside antenna keepout).

4. SMT ASSEMBLY, THT & STENCIL
   - Stencil: 0.10 mm (4 mil) electropolished laser-cut stainless stencil for 0.3 mm pitch FPC and WSON/QFN parts.
   - Polarity: Follow Assembly-Top.pdf / Assembly-Bottom.pdf for Pin-1 markers and reverse-mount SK6812MINI-E cutouts.
   - DNP: Do not populate parts marked DNP in BOM.

5. QUALITY & TESTING
   - Fabrication: IPC-A-600 Class 2, 100% electrical flying-probe test.
   - Assembly: IPC-A-610 Class 2, lead-free RoHS reflow.
",
        banner_prefix = banner_prefix,
        title = spec.board_title,
        rev = spec.revision,
        dims = spec.dimensions_mm,
        rf_line = rf_line,
    )
}

/// Appends one RFC 4180 CSV row directly into `out` without cloning field slices (`RULE-027`).
fn push_csv_row(out: &mut String, fields: &[&str]) {
    for (index, field) in fields.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        if field.contains([',', '"', '\n', '\r']) {
            out.push('"');
            for ch in field.chars() {
                if ch == '"' {
                    out.push('"');
                }
                out.push(ch);
            }
            out.push('"');
        } else {
            out.push_str(field);
        }
    }
    out.push('\n');
}

/// Flushes a parsed CSV row into `rows` if at least one cell contains non-whitespace text.
fn flush_parsed_csv_row(
    rows: &mut Vec<Vec<String>>,
    current_row: &mut Vec<String>,
    current_field: &mut String,
) {
    current_row.push(std::mem::take(current_field));
    if current_row.iter().any(|cell| !cell.trim().is_empty()) {
        rows.push(std::mem::take(current_row));
    } else {
        current_row.clear();
    }
}

/// Parses RFC 4180 CSV text (supporting quoted fields and escaped `""`) into rows of fields,
/// rejecting unterminated quotes and trailing garbage after closing quotes.
fn parse_csv_rows(csv_text: &str, context: &'static str) -> KicadCompilerResult<Vec<Vec<String>>> {
    let text = csv_text.strip_prefix('\u{feff}').unwrap_or(csv_text);
    let mut rows = Vec::new();
    let mut current_row = Vec::new();
    let mut current_field = String::new();
    let mut in_quotes = false;
    let mut just_closed_quote = false;
    let mut chars = text.chars().peekable();

    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    let _ = chars.next();
                    current_field.push('"');
                } else {
                    in_quotes = false;
                    just_closed_quote = true;
                }
            } else {
                current_field.push(ch);
            }
            continue;
        }

        if just_closed_quote {
            match ch {
                ',' => {
                    just_closed_quote = false;
                    current_row.push(std::mem::take(&mut current_field));
                }
                '\r' | '\n' => {
                    just_closed_quote = false;
                    if ch == '\r' && chars.peek() == Some(&'\n') {
                        let _ = chars.next();
                    }
                    flush_parsed_csv_row(&mut rows, &mut current_row, &mut current_field);
                }
                other => {
                    return Err(KicadCompilerError::CsvParse {
                        context,
                        reason: format!("unexpected character `{other}` after closing quote"),
                    });
                }
            }
            continue;
        }

        match ch {
            '"' if current_field.is_empty() => {
                in_quotes = true;
            }
            '"' => {
                return Err(KicadCompilerError::CsvParse {
                    context,
                    reason: "unescaped quote inside unquoted CSV field".to_owned(),
                });
            }
            ',' => {
                current_row.push(std::mem::take(&mut current_field));
            }
            '\r' | '\n' => {
                if ch == '\r' && chars.peek() == Some(&'\n') {
                    let _ = chars.next();
                }
                flush_parsed_csv_row(&mut rows, &mut current_row, &mut current_field);
            }
            other => current_field.push(other),
        }
    }

    if in_quotes {
        return Err(KicadCompilerError::CsvParse {
            context,
            reason: "unterminated quoted CSV field".to_owned(),
        });
    }
    if !current_field.is_empty() || !current_row.is_empty() || just_closed_quote {
        flush_parsed_csv_row(&mut rows, &mut current_row, &mut current_field);
    }

    Ok(rows)
}

/// Normalizes a KiCad pos side/layer string to PCBWay's canonical `"Top"` or `"Bottom"`.
fn normalize_cpl_layer(raw: &str) -> KicadCompilerResult<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "top" | "front" | "f.cu" => Ok("Top"),
        "bottom" | "back" | "b.cu" => Ok("Bottom"),
        other => Err(KicadCompilerError::CsvParse {
            context: "kicad pos CSV",
            reason: format!("unsupported layer value `{other}`; expected Top/Front or Bottom/Back"),
        }),
    }
}

/// Parses and formats a finite numeric millimeter/degree CPL coordinate cleanly (`4` decimal places),
/// stripping only dimension-appropriate case-insensitive suffixes and canonicalizing values that
/// round to `-0.0000` into `"0.0000"`.
fn normalize_cpl_number(
    raw: &str,
    column_name: &'static str,
    unit_kind: CplUnitKind,
) -> KicadCompilerResult<String> {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();
    let suffix_len = match unit_kind {
        CplUnitKind::Millimeters if lower.ends_with("mm") => 2,
        CplUnitKind::Degrees if lower.ends_with("deg") => 3,
        CplUnitKind::Degrees if trimmed.ends_with('°') => '°'.len_utf8(),
        _ => 0,
    };
    let numeric_str = trimmed[..trimmed.len() - suffix_len].trim();
    let value: f64 = numeric_str
        .parse()
        .map_err(|_| KicadCompilerError::CsvParse {
            context: "kicad pos CSV",
            reason: format!("non-numeric {column_name} value `{raw}`"),
        })?;
    if !value.is_finite() {
        return Err(KicadCompilerError::CsvParse {
            context: "kicad pos CSV",
            reason: format!("non-finite {column_name} value `{raw}`"),
        });
    }
    // Round to 4 decimal places BEFORE zero-sign canonicalization so `-0.00001` becomes `"0.0000"`.
    let rounded = (value * 10_000.0).round() / 10_000.0;
    let clean = if rounded == 0.0 { 0.0 } else { rounded };
    Ok(format!("{clean:.4}"))
}

/// Validates BOM row invariants matching `validate_pcbway_package.py` and returns the disjoint
/// `(expected_cpl_designators, excluded_bom_designators)` sets (`RULE-027`).
fn validate_and_partition_bom_rows(
    rows: &[BomRow],
) -> KicadCompilerResult<(BTreeSet<String>, BTreeSet<String>)> {
    if rows.is_empty() {
        return Err(KicadCompilerError::CamNormalization {
            reason: "BOM must contain at least one row".to_owned(),
        });
    }

    let mut expected_cpl_designators = BTreeSet::new();
    let mut excluded_bom_designators = BTreeSet::new();

    for row in rows {
        if row.designators.is_empty() {
            return Err(KicadCompilerError::CamNormalization {
                reason: format!("BOM line {} has no designators", row.line_number),
            });
        }
        for (column, value) in [
            ("Manufacturer", row.manufacturer.as_str()),
            ("MPN", row.mpn.as_str()),
            ("Description", row.description.as_str()),
            ("Package", row.package.as_str()),
        ] {
            if value.trim().is_empty() {
                return Err(KicadCompilerError::CamNormalization {
                    reason: format!("BOM line {} has empty required `{column}`", row.line_number),
                });
            }
        }
        if !row.is_unpopulated() {
            for (column, value) in [
                ("Supplier", row.supplier.as_str()),
                ("Supplier PN", row.supplier_pn.as_str()),
            ] {
                if value.trim().is_empty() {
                    return Err(KicadCompilerError::CamNormalization {
                        reason: format!(
                            "BOM line {} has empty required `{column}`",
                            row.line_number
                        ),
                    });
                }
            }
        }

        let include_in_cpl = !row.is_effectively_dnp() && row.mount_type.is_cpl_populated();
        for raw_designator in &row.designators {
            let designator = raw_designator.trim();
            if designator.is_empty()
                || designator.contains([',', ';'])
                || designator.chars().any(char::is_whitespace)
            {
                return Err(KicadCompilerError::CamNormalization {
                    reason: format!(
                        "BOM line {} contains invalid designator `{raw_designator}`",
                        row.line_number
                    ),
                });
            }
            if expected_cpl_designators.contains(designator)
                || excluded_bom_designators.contains(designator)
            {
                return Err(KicadCompilerError::CamNormalization {
                    reason: format!("duplicate or conflicting BOM designator `{designator}`"),
                });
            }
            if include_in_cpl {
                expected_cpl_designators.insert(designator.to_owned());
            } else {
                excluded_bom_designators.insert(designator.to_owned());
            }
        }
    }

    Ok((expected_cpl_designators, excluded_bom_designators))
}

/// Renders a canonical PCBWay BOM CSV passing `validate_pcbway_package.py`.
pub fn format_pcbway_bom_csv(rows: &[BomRow]) -> KicadCompilerResult<String> {
    let _ = validate_and_partition_bom_rows(rows)?;

    let mut out = String::from(
        "Line #,Designator,Qty,Manufacturer,MPN,Description,Package,Type,Supplier,Supplier PN,Remarks\n",
    );
    for row in rows {
        let line_number = row.line_number.to_string();
        let trimmed_designators: Vec<&str> = row.designators.iter().map(|d| d.trim()).collect();
        let designator_cell = trimmed_designators.join(", ");
        let quantity = trimmed_designators.len().to_string();
        let dnp_remarks;
        let remarks: &str =
            if row.is_effectively_dnp() && !row.remarks.to_ascii_lowercase().contains("dnp") {
                dnp_remarks = if row.remarks.trim().is_empty() {
                    "DNP".to_owned()
                } else {
                    format!("DNP; {}", row.remarks.trim())
                };
                &dnp_remarks
            } else {
                row.remarks.trim()
            };

        push_csv_row(
            &mut out,
            &[
                &line_number,
                &designator_cell,
                &quantity,
                row.manufacturer.trim(),
                row.mpn.trim(),
                row.description.trim(),
                row.package.trim(),
                row.mount_type.as_bom_str(),
                row.supplier.trim(),
                row.supplier_pn.trim(),
                remarks,
            ],
        );
    }
    Ok(out)
}

/// Joins millimeter KiCad `pos` CSV rows against `bom_rows`, retaining ONLY `Type in {SMT, Hybrid}`
/// (strictly excluding `THT`, `DNP`, `Mechanical`, `Fiducial`) and verifying 1:1 exact parity
/// (`cpl_designators == bom_smt_hybrid_designators`).
pub fn normalize_cpl_from_bom(
    raw_pos_csv: &str,
    bom_rows: &[BomRow],
) -> KicadCompilerResult<Vec<CplRow>> {
    let (expected_cpl_designators, excluded_bom_designators) =
        validate_and_partition_bom_rows(bom_rows)?;
    if expected_cpl_designators.is_empty() {
        return Err(KicadCompilerError::CamNormalization {
            reason: "BOM contains zero SMT or Hybrid populated designators for PCBWay CPL"
                .to_owned(),
        });
    }

    let parsed = parse_csv_rows(raw_pos_csv, "kicad pos CSV")?;
    let Some((header, data_rows)) = parsed.split_first() else {
        return Err(KicadCompilerError::CsvParse {
            context: "kicad pos CSV",
            reason: "position CSV is empty".to_owned(),
        });
    };

    let header_map: BTreeMap<String, usize> = header
        .iter()
        .enumerate()
        .map(|(idx, col)| (col.trim().to_ascii_lowercase(), idx))
        .collect();

    let find_col = |aliases: &[&str], label: &str| -> KicadCompilerResult<usize> {
        aliases
            .iter()
            .find_map(|alias| header_map.get(*alias).copied())
            .ok_or_else(|| KicadCompilerError::CsvParse {
                context: "kicad pos CSV",
                reason: format!("missing required column `{label}`"),
            })
    };

    let ref_idx = find_col(&["ref", "designator", "refdes", "name"], "Ref/Designator")?;
    let x_idx = find_col(&["posx", "mid x", "x", "pos x", "center-x(mm)"], "PosX")?;
    let y_idx = find_col(&["posy", "mid y", "y", "pos y", "center-y(mm)"], "PosY")?;
    let rot_idx = find_col(&["rot", "rotation", "angle"], "Rot")?;
    let side_idx = find_col(&["side", "layer"], "Side/Layer")?;

    let mut kept_rows: BTreeMap<String, CplRow> = BTreeMap::new();
    let mut seen_all_pos = BTreeSet::new();
    let mut duplicate_in_cpl = BTreeSet::new();
    let mut extra_in_cpl = BTreeSet::new();

    for (row_offset, row) in data_rows.iter().enumerate() {
        let cell = |idx: usize| row.get(idx).map_or("", String::as_str).trim();
        let designator = cell(ref_idx);
        if designator.is_empty() {
            return Err(KicadCompilerError::CsvParse {
                context: "kicad pos CSV",
                reason: format!("row {} has empty Ref/Designator column", row_offset + 2),
            });
        }
        if !seen_all_pos.insert(designator.to_owned()) {
            duplicate_in_cpl.insert(designator.to_owned());
            continue;
        }

        if excluded_bom_designators.contains(designator) {
            // Strictly omit THT, DNP, Mechanical, and Fiducial parts from PCBWay CPL.
            continue;
        }
        if !expected_cpl_designators.contains(designator) {
            extra_in_cpl.insert(designator.to_owned());
            continue;
        }

        let mid_x_mm = normalize_cpl_number(cell(x_idx), "Mid X", CplUnitKind::Millimeters)?;
        let mid_y_mm = normalize_cpl_number(cell(y_idx), "Mid Y", CplUnitKind::Millimeters)?;
        let rotation_deg = normalize_cpl_number(cell(rot_idx), "Rotation", CplUnitKind::Degrees)?;
        let layer = normalize_cpl_layer(cell(side_idx))?.to_owned();

        kept_rows.insert(
            designator.to_owned(),
            CplRow {
                designator: designator.to_owned(),
                mid_x_mm,
                mid_y_mm,
                layer,
                rotation_deg,
            },
        );
    }

    let kept_designators: BTreeSet<String> = kept_rows.keys().cloned().collect();
    let missing_in_cpl: Vec<String> = expected_cpl_designators
        .difference(&kept_designators)
        .cloned()
        .collect();
    let extra_designators: Vec<String> = extra_in_cpl.into_iter().collect();
    let duplicate_designators: Vec<String> = duplicate_in_cpl.into_iter().collect();

    if !missing_in_cpl.is_empty()
        || !extra_designators.is_empty()
        || !duplicate_designators.is_empty()
    {
        return Err(KicadCompilerError::CplParityMismatch {
            missing_in_cpl,
            extra_in_cpl: extra_designators,
            duplicate_in_cpl: duplicate_designators,
        });
    }

    Ok(kept_rows.into_values().collect())
}

/// Formats normalized CPL rows with exact PCBWay header `Designator,Mid X,Mid Y,Layer,Rotation`.
pub fn format_pcbway_cpl_csv(rows: &[CplRow]) -> String {
    let mut out = String::from("Designator,Mid X,Mid Y,Layer,Rotation\n");
    for row in rows {
        push_csv_row(
            &mut out,
            &[
                row.designator.as_str(),
                row.mid_x_mm.as_str(),
                row.mid_y_mm.as_str(),
                row.layer.as_str(),
                row.rotation_deg.as_str(),
            ],
        );
    }
    out
}

impl KicadRunner {
    /// Exports a complete deterministic PCBWay `01-pcb-pcba/` CAM package from a [`RefilledBoard`]:
    /// flat sorted Gerber/drill ZIP with byte-identical Black & Gold `FAB-NOTES.txt`, standalone
    /// `FAB-NOTES.txt`, BOM CSV, Hybrid-preserving mm CPL CSV (verified 1:1 against BOM), and
    /// Top/Bottom Assembly PDFs (plus optional Schematic PDF).
    ///
    /// Validates all request inputs, builds every artifact in private staging, and verifies 1:1
    /// BOM/CPL parity BEFORE creating or writing any files into `request.output_dir` (`PROG-064`).
    pub fn export_pcbway_cam(
        &self,
        board: &RefilledBoard,
        request: &PcbWayCamRequest,
    ) -> KicadCompilerResult<PcbWayCamOutput> {
        validate_prefix(&request.prefix)?;
        board.verify_fresh(self.config().max_artifact_bytes)?;
        reject_forbidden_system_temp_dir(&request.output_dir)?;
        let bom_csv = format_pcbway_bom_csv(&request.bom_rows)?;
        let canonical_sch = match request.sch_path.as_deref() {
            Some(sch) => Some(ensure_input_file(sch, "schematic file")?),
            None => None,
        };

        let staged = self.create_staged_dir("kicad-pcbway-cam")?;
        let raw_gerbers_dir = ensure_private_dir(&staged.path().join("raw-gerbers"))?;
        let raw_drills_dir = ensure_private_dir(&staged.path().join("raw-drills"))?;
        let _raw_cam = self.export_gerbers_and_drill(board, &raw_gerbers_dir, &raw_drills_dir)?;

        let normalized_files =
            normalize_gerber_and_drill_dir(&raw_gerbers_dir, &raw_drills_dir, &request.prefix)?;

        let fab_notes_text = render_fab_notes(&request.fab_notes);
        let fab_notes_bytes = fab_notes_text.as_bytes();

        let mut zip_entries: Vec<ZipEntry> = normalized_files
            .into_iter()
            .map(|file| ZipEntry {
                name: file.filename,
                bytes: file.bytes,
            })
            .collect();
        zip_entries.push(ZipEntry {
            name: "FAB-NOTES.txt".to_owned(),
            bytes: fab_notes_bytes.to_vec(),
        });
        zip_entries.sort_by(|a, b| a.name.cmp(&b.name));
        let zip_entry_names: Vec<String> = zip_entries.iter().map(|e| e.name.clone()).collect();
        let zip_bytes = build_deterministic_flat_zip(&zip_entries)?;

        // Read raw KiCad pos CSV directly from staging without an extra disk round-trip.
        let raw_pos_bytes = self.run_staged_file(
            &StagedExportSpec {
                stage_prefix: "kicad-pos",
                staged_filename: "pos-raw.csv",
                operation: "pcb export pos",
                working_dir: board.pcb_path().parent(),
                max_bytes: self.config().max_report_bytes,
            },
            |out| build_export_pos_args(board.pcb_path(), out),
        )?;
        let raw_pos_text =
            String::from_utf8(raw_pos_bytes).map_err(|_| KicadCompilerError::CsvParse {
                context: "kicad pos CSV",
                reason: "KiCad position CSV is not valid UTF-8".to_owned(),
            })?;
        let cpl_rows = normalize_cpl_from_bom(&raw_pos_text, &request.bom_rows)?;
        let cpl_csv = format_pcbway_cpl_csv(&cpl_rows);

        // Stage all PDFs before creating or committing anything inside `request.output_dir`.
        let pdf_payloads = self.stage_pdfs(board, canonical_sch.as_deref())?;

        let out_dir = ensure_private_dir(&request.output_dir)?;
        let gerber_zip_path = atomic_write_private(
            &out_dir,
            format!("{}-gerbers.zip", request.prefix),
            &zip_bytes,
        )?;
        let fab_notes_path = atomic_write_private(&out_dir, "FAB-NOTES.txt", fab_notes_bytes)?;
        let bom_csv_path = atomic_write_private(
            &out_dir,
            format!("{}-BOM.csv", request.prefix),
            bom_csv.as_bytes(),
        )?;
        let cpl_csv_path = atomic_write_private(
            &out_dir,
            format!("{}-CPL.csv", request.prefix),
            cpl_csv.as_bytes(),
        )?;
        let assembly_top_pdf_path = atomic_write_private(
            &out_dir,
            format!("{}-Assembly-Top.pdf", request.prefix),
            &pdf_payloads.top_bytes,
        )?;
        let assembly_bottom_pdf_path = atomic_write_private(
            &out_dir,
            format!("{}-Assembly-Bottom.pdf", request.prefix),
            &pdf_payloads.bottom_bytes,
        )?;
        let schematic_pdf_path = match pdf_payloads.schematic_bytes {
            Some(bytes) => Some(atomic_write_private(
                &out_dir,
                format!("{}-Schematic.pdf", request.prefix),
                &bytes,
            )?),
            None => None,
        };

        Ok(PcbWayCamOutput {
            gerber_zip_path,
            fab_notes_path,
            bom_csv_path,
            cpl_csv_path,
            assembly_top_pdf_path,
            assembly_bottom_pdf_path,
            schematic_pdf_path,
            zip_entries: zip_entry_names,
            cpl_rows,
        })
    }
}

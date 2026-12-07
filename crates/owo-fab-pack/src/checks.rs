//! Pre-flight ECAD/Blender gates, MPN banlist, negation-aware Black & Gold finish lock, and strict CPL parity.

use std::collections::BTreeSet;

use owo_blender_bridge::BlenderJobReport;
use owo_cad_core::connectivity::ConnectivityReport;
use owo_cad_core::linter::LintReport;
use owo_kicad_compiler::{BomMountType, BomRow, CplRow, DrcReport, ErcReport};
use serde::{Deserialize, Serialize};

use crate::error::{BannedMpnViolation, FabPackError, FabPackResult};

/// Default minimum FDM wall thickness threshold in millimeters enforced before Bambu Lab packaging.
pub const DEFAULT_MIN_FDM_WALL_MM: f64 = 0.80;

/// Locked MPN banlist pairs `(banned_uppercase_mpn, plain_english_reason)`.
const BANNED_EXACT_MPNS: [(&str, &str); 6] = [
    (
        "USB2514B-AEZG",
        "obsolete/unorderable MPN; use locked USB2514B-AEZC or active industrial USB2514BI-AEZG (ADR-0011)",
    ),
    (
        "TPS2553-1DBVR",
        "latch-off -1 variant is banned; use auto-retry TPS2553DBVR (ADR-0011)",
    ),
    (
        "MAX98357AETE+",
        "bare MAX98357AETE+ without tape-and-reel suffix is banned; require MAX98357AETE+T (ADR-0011)",
    ),
    (
        "GD25Q16ETIGR",
        "150-mil narrow SOP-8 package is banned; require 208-mil GD25Q16ESIGR matching W25Q128JVSIQ (ADR-0011)",
    ),
    (
        "399-10-105-10-009000",
        "wrong Mill-Max pin height; require 399-10-105-10-008000 (MM #1940, Z_pogo = 10.17 mm, ADR-0012)",
    ),
    (
        "DRV5032FADBZR",
        "Hall-effect dock switch is retired under ADR-0012 resistive POGO_DOCK_ID architecture",
    ),
];

/// Summary of ECAD pre-flight verification gates checked prior to PCBWay packaging.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EcadPreflightSummary {
    /// Whether `connectivity-tests.toml` evaluation passed.
    pub connectivity_passed: bool,
    /// Number of connectivity rules evaluated.
    pub connectivity_rules_evaluated: usize,
    /// Non-excluded ERC error count (must be `0`).
    pub erc_errors: usize,
    /// Non-excluded DRC error count (must be `0`).
    pub drc_errors: usize,
    /// Non-excluded DRC unconnected item count (must be `0`).
    pub drc_unconnected_items: usize,
    /// OwO 7-Rule linter error count (must be `0`).
    pub owo_lint_errors: usize,
}

/// Configurable thresholds for headless Blender printability gates prior to Bambu Lab packaging.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BambuPrintGateThresholds {
    /// Minimum required inward-normal FDM wall thickness in millimeters (default `0.80 mm`).
    pub min_fdm_wall_mm: f64,
    /// Whether every audited mesh must be watertight/manifold with positive signed volume.
    pub require_watertight: bool,
    /// Whether the BVH collision matrix must report zero collisions (`true` by default).
    pub require_zero_bvh_collisions: bool,
    /// Optional ceiling on downward overhang area above the build plate in `mm^2`.
    pub max_overhang_area_mm2: Option<f64>,
}

impl Default for BambuPrintGateThresholds {
    fn default() -> Self {
        Self {
            min_fdm_wall_mm: DEFAULT_MIN_FDM_WALL_MM,
            require_watertight: true,
            require_zero_bvh_collisions: true,
            max_overhang_area_mm2: None,
        }
    }
}

/// Per-part printability audit entry recorded in `printability-report.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PartPrintabilityRecord {
    /// Audited part name.
    pub name: String,
    /// Whether `bmesh` confirmed watertight manifold geometry with positive signed volume.
    pub is_watertight: bool,
    /// Measured minimum wall thickness in millimeters.
    pub min_wall_thickness_mm: Option<f64>,
    /// Whether the part met the `>= 0.80 mm` FDM wall-thickness gate.
    pub passes_fdm_wall_thickness: bool,
    /// Downward overhang cutoff angle in degrees.
    pub overhang_angle_deg: f64,
    /// Total downward face area exceeding `overhang_angle_deg` in `mm^2`.
    pub overhang_area_mm2: f64,
    /// `true` when `overhang_area_mm2 > 0.0` (advisory support-generation flag).
    pub needs_supports: bool,
}

/// Verified Blender printability summary persisted into `printability-report.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BambuPrintabilitySummary {
    /// Blender version string reported by `headless_runner.py`.
    pub blender_version: String,
    /// Applied FDM wall-thickness floor in millimeters.
    pub min_fdm_wall_mm: f64,
    /// Total audited parts passing manifold and wall-thickness checks.
    pub audited_part_count: usize,
    /// Number of BVH collisions detected (`0` on pass).
    pub bvh_collision_count: usize,
    /// Number of unordered part pairs checked in the BVH matrix.
    pub bvh_pairs_checked: usize,
    /// Minimum measured wall thickness across all audited parts in millimeters.
    pub worst_min_wall_thickness_mm: Option<f64>,
    /// Total downward overhang area across all audited parts in `mm^2`.
    pub total_overhang_area_mm2: f64,
    /// Per-part manifold, wall-thickness, and overhang metrics.
    pub parts: Vec<PartPrintabilityRecord>,
}

/// Enforces all four mandatory ECAD pre-flight gates (`connectivity`, `ERC == 0`, `DRC == 0`, `OwO 7-rules == 0`).
pub fn verify_ecad_preflight(
    connectivity: &ConnectivityReport,
    erc: &ErcReport,
    drc: &DrcReport,
    lint: &LintReport,
) -> FabPackResult<EcadPreflightSummary> {
    let mut details = Vec::new();

    if !connectivity.passed || connectivity.failed_rules > 0 {
        details.push(format!(
            "connectivity-tests failed ({}/{} rules failed on `{}`)",
            connectivity.failed_rules, connectivity.total_rules, connectivity.board
        ));
    }

    let erc_errors = erc.error_count();
    if erc_errors > 0 {
        details.push(format!("ERC reported {erc_errors} non-excluded error(s)"));
    }

    let drc_errors = drc.error_count();
    let drc_unconnected_items = drc.unconnected_count();
    if drc_errors > 0 {
        details.push(format!("DRC reported {drc_errors} non-excluded error(s)"));
    }
    if drc_unconnected_items > 0 {
        details.push(format!(
            "DRC reported {drc_unconnected_items} unconnected net item(s)"
        ));
    }

    if !lint.passed || lint.error_count > 0 {
        details.push(format!(
            "OwO 7-Rule linter reported {} error(s) on `{}`",
            lint.error_count, lint.project_name
        ));
    }

    if !details.is_empty() {
        return Err(FabPackError::PreflightFailed {
            gate: "ecad",
            details,
        });
    }

    Ok(EcadPreflightSummary {
        connectivity_passed: true,
        connectivity_rules_evaluated: connectivity.total_rules,
        erc_errors,
        drc_errors,
        drc_unconnected_items,
        owo_lint_errors: lint.error_count,
    })
}

/// Checks a single MPN string against the locked OwO banlist, returning the violation reason if banned.
pub fn check_banned_mpn_str(raw_mpn: &str) -> Option<&'static str> {
    let normalized = raw_mpn.trim().to_ascii_uppercase();
    for token in normalized
        .split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '/' | '(' | ')'))
        .filter(|tok| !tok.is_empty())
    {
        for (banned, reason) in BANNED_EXACT_MPNS {
            if token == banned {
                return Some(reason);
            }
        }
        if token == "MAX98357AETE" {
            return Some(
                "bare MAX98357AETE without +T tape-and-reel suffix is banned; require MAX98357AETE+T (ADR-0011)",
            );
        }
    }
    None
}

/// Hard-fails if any BOM row contains a banned MPN (`USB2514B-AEZG`, `TPS2553-1DBVR`, bare
/// `MAX98357AETE+`, `GD25Q16ETIGR`, `399-10-105-10-009000`, `DRV5032FADBZR`).
pub fn check_banned_mpns(bom_rows: &[BomRow]) -> FabPackResult<()> {
    let mut violations = Vec::new();
    for row in bom_rows {
        if let Some(reason) = check_banned_mpn_str(&row.mpn) {
            violations.push(BannedMpnViolation {
                designators: row.designators.clone(),
                mpn: row.mpn.clone(),
                reason: reason.to_owned(),
            });
        }
    }
    if !violations.is_empty() {
        return Err(FabPackError::BannedMpnDetected { violations });
    }
    Ok(())
}

/// Returns `true` when `row` is Do-Not-Populate by flag, mount type, or remarks (`RULE-027`).
fn is_bom_row_dnp(row: &BomRow) -> bool {
    let remarks_lower = row.remarks.to_ascii_lowercase();
    row.dnp
        || matches!(row.mount_type, BomMountType::Dnp)
        || remarks_lower.contains("dnp")
        || remarks_lower.contains("do not populate")
}

/// Verifies exact 1:1 `cpl_designators == bom_smt_hybrid_designators` parity (`#85`).
///
/// Strictly rejects any missing SMT/Hybrid part, any DNP/THT/Mechanical/Fiducial/unknown part
/// appearing in `cpl_rows`, and any duplicate designator in `cpl_rows`.
pub fn verify_strict_cpl_parity(bom_rows: &[BomRow], cpl_rows: &[CplRow]) -> FabPackResult<()> {
    let mut expected_smt_hybrid = BTreeSet::new();
    for row in bom_rows {
        if !is_bom_row_dnp(row) && row.mount_type.is_cpl_populated() {
            for designator in &row.designators {
                let trimmed = designator.trim();
                if !trimmed.is_empty() {
                    expected_smt_hybrid.insert(trimmed.to_owned());
                }
            }
        }
    }

    let mut actual_cpl = BTreeSet::new();
    let mut duplicate_in_cpl = BTreeSet::new();
    for row in cpl_rows {
        let trimmed = row.designator.trim();
        if !actual_cpl.insert(trimmed.to_owned()) {
            duplicate_in_cpl.insert(trimmed.to_owned());
        }
    }

    let missing_in_cpl: Vec<String> = expected_smt_hybrid
        .difference(&actual_cpl)
        .cloned()
        .collect();
    let extra_in_cpl: Vec<String> = actual_cpl
        .difference(&expected_smt_hybrid)
        .cloned()
        .collect();
    let duplicate_list: Vec<String> = duplicate_in_cpl.into_iter().collect();

    if !missing_in_cpl.is_empty() || !extra_in_cpl.is_empty() || !duplicate_list.is_empty() {
        return Err(FabPackError::CplParityViolation {
            missing_in_cpl,
            extra_in_cpl,
            duplicate_in_cpl: duplicate_list,
        });
    }

    Ok(())
}

/// Extracts lowercase ASCII word tokens (`[a-z0-9']+`) from `text`.
fn ascii_word_tokens(text: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    for ch in text.chars() {
        if ch.is_ascii_alphanumeric() || ch == '\'' {
            current.push(ch.to_ascii_lowercase());
        } else if !current.is_empty() {
            tokens.push(std::mem::take(&mut current));
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

/// Returns `true` when `tokens` contains `word` as a whole word.
fn has_word(tokens: &[String], word: &str) -> bool {
    tokens.iter().any(|tok| tok == word)
}

/// Returns `true` when `tokens` contains the exact adjacent pair `(first, second)`.
fn has_adjacent_words(tokens: &[String], first: &str, second: &str) -> bool {
    tokens
        .windows(2)
        .any(|pair| pair[0] == first && pair[1] == second)
}

/// Returns `true` when `raw_line` describes a solder mask specification.
fn is_solder_mask_line(raw_line: &str) -> bool {
    let tokens = ascii_word_tokens(raw_line);
    has_word(&tokens, "mask")
        || has_word(&tokens, "soldermask")
        || has_word(&tokens, "lpi")
        || has_adjacent_words(&tokens, "solder", "mask")
}

/// Returns `true` when `raw_line` describes a silkscreen/legend specification.
fn is_silkscreen_line(raw_line: &str) -> bool {
    let tokens = ascii_word_tokens(raw_line);
    has_word(&tokens, "silkscreen")
        || has_word(&tokens, "silk")
        || has_word(&tokens, "legend")
        || has_adjacent_words(&tokens, "silk", "screen")
}

/// Returns `true` if `byte` is an ASCII word character (`[A-Za-z0-9_]`).
fn is_word_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

/// Returns `true` if the byte slice `lower` has a word boundary at `pos` (for start/end of match).
fn is_word_boundary(bytes: &[u8], pos: usize) -> bool {
    if pos == 0 || pos >= bytes.len() {
        return true;
    }
    !is_word_byte(bytes[pos - 1]) || !is_word_byte(bytes[pos])
}

/// Strips post-negation clauses like `"HASL not allowed"`, `"Green solder mask is prohibited"`,
/// or `"Matte Black forbidden"` from a single line.
fn strip_post_negated_clauses(line: &str) -> String {
    const POST_NEGATION_MARKERS: [&str; 7] = [
        "not allowed",
        "not permitted",
        "not used",
        "not acceptable",
        "prohibited",
        "disallowed",
        "forbidden",
    ];
    const SUBJECT_KEYWORDS: [&str; 4] = ["hasl", "green", "matte", "enig"];

    let mut result = line.to_owned();
    loop {
        let lower = result.to_ascii_lowercase();
        let lower_bytes = lower.as_bytes();
        let mut found_span: Option<(usize, usize)> = None;

        for marker in POST_NEGATION_MARKERS {
            let mut search_from = 0;
            while let Some(rel) = lower[search_from..].find(marker) {
                let marker_start = search_from + rel;
                let marker_end = marker_start + marker.len();
                let start_ok = marker_start == 0 || !is_word_byte(lower_bytes[marker_start - 1]);
                let end_ok =
                    marker_end == lower_bytes.len() || !is_word_byte(lower_bytes[marker_end]);
                if start_ok && end_ok {
                    let punct_start = lower[..marker_start]
                        .rfind([',', '.', ';', '(', ')', ':', '—', '–'])
                        .map_or(0, |idx| {
                            idx + lower[idx..].chars().next().map_or(1, char::len_utf8)
                        });
                    let dash_start = lower[..marker_start].rfind(" - ").map_or(0, |idx| idx + 3);
                    let clause_start = punct_start.max(dash_start);
                    let clause_prefix = &lower[clause_start..marker_start];
                    if SUBJECT_KEYWORDS.iter().any(|kw| clause_prefix.contains(kw)) {
                        found_span = Some((clause_start, marker_end));
                        break;
                    }
                }
                search_from = marker_end;
            }
            if found_span.is_some() {
                break;
            }
        }

        let Some((start, end)) = found_span else {
            break;
        };
        result.replace_range(start..end, " ");
    }
    result
}

/// Strips leading-negation clauses (`do not`, `don't`, `never`, `no`, `not`, `without`, `omit`,
/// `avoid`) up to the next clause delimiter (`,`, `.`, `;`, `)`, `\n`) on a single line.
fn strip_leading_negated_clauses(line: &str) -> String {
    const LEADING_NEGATIONS: [&str; 8] = [
        "do not", "don't", "never", "without", "omit", "avoid", "not", "no",
    ];

    let mut result = line.to_owned();
    loop {
        let lower = result.to_ascii_lowercase();
        let lower_bytes = lower.as_bytes();
        let mut earliest: Option<usize> = None;

        for marker in LEADING_NEGATIONS {
            let mut search_from = 0;
            while let Some(rel) = lower[search_from..].find(marker) {
                let start = search_from + rel;
                let end = start + marker.len();
                let start_ok = start == 0 || !is_word_byte(lower_bytes[start - 1]);
                let end_ok = end == lower_bytes.len()
                    || (!is_word_byte(lower_bytes[end]) && lower_bytes[end] != b'-');
                // Keep hyphenated modifiers like `no-clean` from triggering a leading negation.
                if start_ok && end_ok && is_word_boundary(lower_bytes, start) {
                    earliest = Some(earliest.map_or(start, |cur| cur.min(start)));
                    break;
                }
                search_from = end;
            }
        }

        let Some(start) = earliest else {
            break;
        };
        let end = result[start..]
            .find([',', '.', ';', ')'])
            .map_or(result.len(), |offset| start + offset);
        result.replace_range(start..end, " ");
    }
    result
}

/// Strips both post-negated and leading-negated clauses from a single line of `FAB-NOTES.txt`.
fn strip_negated_clauses(line: &str) -> String {
    let without_post = strip_post_negated_clauses(line);
    strip_leading_negated_clauses(&without_post)
}

/// Returns `true` when `line` contains a valid `2U"` / `2 µin` / `2 micro-inch` gold thickness
/// specification not preceded by another digit or decimal point (rejecting `1U"`, `0.2U"`, `1.2 µin`).
fn contains_enig_two_microinch(line: &str) -> bool {
    let bytes = line.as_bytes();
    for (idx, &byte) in bytes.iter().enumerate() {
        if byte != b'2' {
            continue;
        }
        if idx > 0 && (bytes[idx - 1].is_ascii_digit() || bytes[idx - 1] == b'.') {
            continue;
        }
        let mut cursor = idx + 1;
        if cursor < bytes.len() && bytes[cursor] == b'.' {
            let frac_start = cursor + 1;
            let mut frac_end = frac_start;
            while frac_end < bytes.len() && bytes[frac_end] == b'0' {
                frac_end += 1;
            }
            if frac_end == frac_start
                || (frac_end < bytes.len() && bytes[frac_end].is_ascii_digit())
            {
                continue;
            }
            cursor = frac_end;
        }
        if cursor < bytes.len() && bytes[cursor].is_ascii_digit() {
            continue;
        }
        while cursor < bytes.len() && matches!(bytes[cursor], b' ' | b'\t') {
            cursor += 1;
        }
        let rest = &line[cursor..];
        if starts_with_microinch_unit(rest) {
            return true;
        }
    }
    false
}

/// Returns `true` if `rest` starts with a micro-inch unit token (`u"`, `u''`, `u”`, `u″`, `uin`,
/// `µ"`, `µin`, `μ"`, `μin`, `micro-inch`, `microinch`, `micro inch`).
fn starts_with_microinch_unit(rest: &str) -> bool {
    let mut chars = rest.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if matches!(first, 'u' | 'U' | 'µ' | 'μ') {
        let after_prefix = chars.as_str();
        if after_prefix.starts_with('"')
            || after_prefix.starts_with("''")
            || after_prefix.starts_with('”')
            || after_prefix.starts_with('″')
        {
            return true;
        }
        if after_prefix.len() >= 2 && after_prefix[..2].eq_ignore_ascii_case("in") {
            let tail = &after_prefix[2..];
            return tail
                .chars()
                .next()
                .is_none_or(|c| !c.is_ascii_alphanumeric());
        }
        return false;
    }

    let lower = rest.to_ascii_lowercase();
    for prefix in [
        "micro-inches",
        "micro-inch",
        "micro inches",
        "micro inch",
        "microinches",
        "microinch",
    ] {
        if let Some(tail) = lower.strip_prefix(prefix) {
            return tail
                .chars()
                .next()
                .is_none_or(|c| !c.is_ascii_alphanumeric());
        }
    }
    false
}

/// Validates `FAB-NOTES.txt` under the negation-aware Black & Gold finish lock (`ADR-0005` / `ADR-0011`).
///
/// Requires positive `Matte Black` solder mask + positive `ENIG 2U"` (`2 µin`) immersion gold +
/// positive `White` silkscreen, and rejects positive `HASL` or `Green` solder mask while allowing
/// explicit prohibition clauses (e.g., `"DO NOT SUBSTITUTE HASL"`, `"never use green"`).
pub fn validate_black_and_gold_finish(
    fab_notes_text: &str,
    source_name: &str,
) -> FabPackResult<()> {
    let mut has_matte_black_mask = false;
    let mut has_enig_two_microinch = false;
    let mut has_white_silkscreen = false;
    let mut has_disallowed_green_mask = false;
    let mut has_disallowed_hasl = false;

    for raw_line in fab_notes_text.lines() {
        let positive_line = strip_negated_clauses(raw_line);
        let positive_tokens = ascii_word_tokens(&positive_line);
        let mask_line = is_solder_mask_line(raw_line);
        let silk_line = is_silkscreen_line(raw_line);

        if mask_line && has_word(&positive_tokens, "green") {
            has_disallowed_green_mask = true;
        }
        if mask_line && has_adjacent_words(&positive_tokens, "matte", "black") {
            has_matte_black_mask = true;
        }
        if has_word(&positive_tokens, "hasl") {
            has_disallowed_hasl = true;
        }
        if has_word(&positive_tokens, "enig") && contains_enig_two_microinch(&positive_line) {
            has_enig_two_microinch = true;
        }
        if silk_line && has_word(&positive_tokens, "white") {
            has_white_silkscreen = true;
        }
    }

    let mut errors = Vec::new();
    if has_disallowed_green_mask {
        errors.push(
            "Green solder mask is disallowed; specify Matte Black LPI solder mask".to_owned(),
        );
    }
    if !has_matte_black_mask {
        errors.push(
            "missing required positive 'Matte Black' LPI solder mask specification".to_owned(),
        );
    }
    if has_disallowed_hasl {
        errors
            .push("HASL surface finish is disallowed; specify ENIG 2U\" immersion gold".to_owned());
    }
    if !has_enig_two_microinch {
        errors.push(
            "missing required positive 'ENIG 2U\"' (2 µin) immersion gold surface finish specification"
                .to_owned(),
        );
    }
    if !has_white_silkscreen {
        errors.push("missing required positive 'White' silkscreen specification".to_owned());
    }

    if !errors.is_empty() {
        return Err(FabPackError::FinishLockViolation {
            source_label: source_name.to_owned(),
            errors,
        });
    }

    Ok(())
}

/// Enforces all mandatory `#84` Blender printability gates prior to Bambu Lab packaging:
/// `bmesh` watertight/manifold geometry, FDM wall thickness `>= 0.80 mm`, valid overhang audit,
/// and BVH zero-collision clearance.
pub fn verify_bambu_blender_preflight(
    report: &BlenderJobReport,
    thresholds: &BambuPrintGateThresholds,
) -> FabPackResult<BambuPrintabilitySummary> {
    if !thresholds.min_fdm_wall_mm.is_finite() || thresholds.min_fdm_wall_mm <= 0.0 {
        return Err(FabPackError::InvalidRequest {
            reason: format!(
                "min_fdm_wall_mm must be finite and > 0 (got {})",
                thresholds.min_fdm_wall_mm
            ),
        });
    }
    if let Some(max_oh) = thresholds.max_overhang_area_mm2
        && (!max_oh.is_finite() || max_oh < 0.0)
    {
        return Err(FabPackError::InvalidRequest {
            reason: format!("max_overhang_area_mm2 must be finite and >= 0 (got {max_oh})"),
        });
    }

    let mut details = Vec::new();
    if !report.passed {
        details.push("Blender job aggregate `passed` flag is false".to_owned());
    }

    if report.mesh_audits.is_empty() {
        details.push(
            "Blender report contains zero `mesh_audits` entries (manifold & FDM wall checks required)"
                .to_owned(),
        );
    }

    let mut worst_min_wall: Option<f64> = None;
    let mut total_overhang_area_mm2 = 0.0_f64;
    let mut part_records = Vec::with_capacity(report.mesh_audits.len());

    for audit in &report.mesh_audits {
        if thresholds.require_watertight
            && (!audit.is_watertight
                || audit.non_manifold_edges > 0
                || audit.non_manifold_verts > 0
                || audit.non_contiguous_edges > 0
                || !audit.signed_volume_mm3.is_finite()
                || audit.signed_volume_mm3 <= 0.0)
        {
            details.push(format!(
                "part `{}` failed bmesh manifold/watertight check (watertight={}, non_manifold_edges={}, non_manifold_verts={}, non_contiguous_edges={}, volume={:.3} mm^3)",
                audit.name,
                audit.is_watertight,
                audit.non_manifold_edges,
                audit.non_manifold_verts,
                audit.non_contiguous_edges,
                audit.signed_volume_mm3,
            ));
        }

        let wall_ok = match audit.min_wall_thickness_mm {
            Some(wall) if wall.is_finite() => {
                worst_min_wall = Some(worst_min_wall.map_or(wall, |cur| cur.min(wall)));
                audit.passes_fdm_wall_thickness && wall + 1e-6 >= thresholds.min_fdm_wall_mm
            }
            _ => false,
        };
        if !wall_ok {
            details.push(format!(
                "part `{}` failed FDM wall-thickness gate (measured={:?} mm, required >= {:.2} mm)",
                audit.name, audit.min_wall_thickness_mm, thresholds.min_fdm_wall_mm
            ));
        }

        if !audit.overhang_area_mm2.is_finite() || audit.overhang_area_mm2 < 0.0 {
            details.push(format!(
                "part `{}` reported invalid overhang_area_mm2 ({})",
                audit.name, audit.overhang_area_mm2
            ));
        } else {
            total_overhang_area_mm2 += audit.overhang_area_mm2;
            if let Some(max_oh) = thresholds.max_overhang_area_mm2
                && audit.overhang_area_mm2 > max_oh
            {
                details.push(format!(
                    "part `{}` overhang area {:.2} mm^2 exceeds ceiling {:.2} mm^2",
                    audit.name, audit.overhang_area_mm2, max_oh
                ));
            }
        }

        part_records.push(PartPrintabilityRecord {
            name: audit.name.clone(),
            is_watertight: audit.is_watertight,
            min_wall_thickness_mm: audit.min_wall_thickness_mm,
            passes_fdm_wall_thickness: wall_ok,
            overhang_angle_deg: audit.overhang_angle_deg,
            overhang_area_mm2: audit.overhang_area_mm2,
            needs_supports: audit.overhang_area_mm2 > 0.0,
        });
    }

    let (bvh_collision_count, bvh_pairs_checked) = match &report.collision_matrix {
        Some(matrix) => {
            if thresholds.require_zero_bvh_collisions
                && (!matrix.passed || matrix.collision_count > 0)
            {
                let colliding_pairs: Vec<String> = matrix
                    .pairs
                    .iter()
                    .filter(|p| p.colliding)
                    .map(|p| format!("{} <-> {}", p.part_a, p.part_b))
                    .collect();
                details.push(format!(
                    "BVH collision matrix failed with {} collision(s): [{}]",
                    matrix.collision_count,
                    colliding_pairs.join(", ")
                ));
            }
            (matrix.collision_count, matrix.total_pairs)
        }
        None => {
            if thresholds.require_zero_bvh_collisions && report.mesh_audits.len() >= 2 {
                details.push(
                    "BVH collision_matrix missing from Blender report for multi-part bundle"
                        .to_owned(),
                );
            }
            (0, 0)
        }
    };

    if !details.is_empty() {
        return Err(FabPackError::PreflightFailed {
            gate: "blender_printability",
            details,
        });
    }

    Ok(BambuPrintabilitySummary {
        blender_version: report.blender_version_string.clone(),
        min_fdm_wall_mm: thresholds.min_fdm_wall_mm,
        audited_part_count: part_records.len(),
        bvh_collision_count,
        bvh_pairs_checked,
        worst_min_wall_thickness_mm: worst_min_wall,
        total_overhang_area_mm2,
        parts: part_records,
    })
}

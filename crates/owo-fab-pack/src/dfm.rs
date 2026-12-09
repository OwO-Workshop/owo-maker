//! Deterministic 100% offline DFM rule profiles (`pcbway`, `jlcpcb`, `oshpark`, `generic`)
//! enforcing `ADR-0014` (`local_only = true`, `dfm.allow_cloud_upload = false`) with zero
//! network calls or external fabrication API dependencies.

use std::fmt;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use owo_cad_core::sexpr::{Sexpr, parse_sexpr};
use serde::{Deserialize, Serialize};

use crate::checks::BambuPrintabilitySummary;
use crate::error::{FabPackError, FabPackResult};
use crate::gates::validate_clean_path;
use crate::pcbway::reject_forbidden_system_temp;

/// Schema version for [`DfmCheckReport`].
pub const DFM_REPORT_SCHEMA_VERSION: u32 = 1;
/// Default auto-discovered offline metrics filename inside a target fabrication directory.
pub const DEFAULT_DFM_METRICS_FILENAME: &str = "dfm-metrics.json";
/// Floating-point comparison tolerance in millimeters (`1 nm`) to avoid IEEE-754 boundary noise.
const FLOAT_EPSILON_MM: f64 = 1e-6;
/// Maximum directory recursion depth when scanning a target fabrication directory.
const MAX_SCAN_DEPTH: usize = 6;
/// Maximum filesystem entries inspected during one offline DFM scan (fail-closed DoS cap).
const MAX_SCAN_ENTRIES: usize = 2048;
/// Maximum byte size accepted for JSON metric/report files (`256 KiB`).
const MAX_JSON_FILE_BYTES: u64 = 256 * 1024;
/// Maximum byte size accepted for Excellon drill files (`4 MiB`).
const MAX_EXCELLON_FILE_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum byte size accepted for `.kicad_pcb` files (`16 MiB`).
const MAX_KICAD_PCB_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum bytes scanned when verifying a STEP file header and B-Rep shape marker (`64 MiB`).
const MAX_STEP_SCAN_BYTES: u64 = 64 * 1024 * 1024;

/// Supported offline fabrication DFM rule profiles (`ADR-0014`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DfmProfile {
    /// PCBWay standard FR-4 PCB + CNC/FDM enclosure baseline.
    #[serde(rename = "pcbway")]
    PcbWay,
    /// JLCPCB standard FR-4 PCB + enclosure baseline.
    #[serde(rename = "jlcpcb")]
    Jlcpcb,
    /// OSH Park standard 2/4-layer FR-4 PCB + enclosure baseline.
    #[serde(rename = "oshpark")]
    OshPark,
    /// Conservative generic cross-fab baseline.
    #[serde(rename = "generic")]
    Generic,
}

impl DfmProfile {
    /// Returns all supported offline DFM profiles in canonical order.
    #[must_use]
    pub const fn all() -> [Self; 4] {
        [Self::PcbWay, Self::Jlcpcb, Self::OshPark, Self::Generic]
    }

    /// Returns the canonical lowercase CLI/MCP identifier for this profile.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PcbWay => "pcbway",
            Self::Jlcpcb => "jlcpcb",
            Self::OshPark => "oshpark",
            Self::Generic => "generic",
        }
    }

    /// Parses a profile identifier (`pcbway`, `jlcpcb`, `oshpark`, `generic`), failing closed on unknown values.
    pub fn from_profile_str(raw: &str) -> FabPackResult<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "pcbway" => Ok(Self::PcbWay),
            "jlcpcb" => Ok(Self::Jlcpcb),
            "oshpark" => Ok(Self::OshPark),
            "generic" => Ok(Self::Generic),
            other => Err(FabPackError::InvalidRequest {
                reason: format!(
                    "unknown DFM profile '{other}' (expected 'pcbway', 'jlcpcb', 'oshpark', or 'generic')"
                ),
            }),
        }
    }

    /// Returns the deterministic offline rule thresholds (in millimeters) for this profile.
    #[must_use]
    pub const fn thresholds(self) -> DfmRuleThresholds {
        match self {
            Self::PcbWay => DfmRuleThresholds {
                min_wall_thickness_mm: 0.80,
                min_trace_width_mm: 0.1524,
                min_trace_space_mm: 0.1524,
                min_drill_diameter_mm: 0.30,
                min_annular_ring_mm: 0.15,
                min_solder_mask_dam_mm: 0.10,
            },
            Self::Jlcpcb => DfmRuleThresholds {
                min_wall_thickness_mm: 0.80,
                min_trace_width_mm: 0.127,
                min_trace_space_mm: 0.127,
                min_drill_diameter_mm: 0.30,
                min_annular_ring_mm: 0.13,
                min_solder_mask_dam_mm: 0.10,
            },
            Self::OshPark => DfmRuleThresholds {
                min_wall_thickness_mm: 0.80,
                min_trace_width_mm: 0.1524,
                min_trace_space_mm: 0.1524,
                min_drill_diameter_mm: 0.254,
                min_annular_ring_mm: 0.127,
                min_solder_mask_dam_mm: 0.1016,
            },
            Self::Generic => DfmRuleThresholds {
                min_wall_thickness_mm: 1.00,
                min_trace_width_mm: 0.1524,
                min_trace_space_mm: 0.1524,
                min_drill_diameter_mm: 0.30,
                min_annular_ring_mm: 0.15,
                min_solder_mask_dam_mm: 0.1016,
            },
        }
    }
}

impl fmt::Display for DfmProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Deterministic minimum manufacturing thresholds (in millimeters) for a [`DfmProfile`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DfmRuleThresholds {
    /// Minimum enclosure/mechanical wall thickness in millimeters.
    pub min_wall_thickness_mm: f64,
    /// Minimum PCB copper trace width in millimeters.
    pub min_trace_width_mm: f64,
    /// Minimum PCB copper trace-to-trace spacing/clearance in millimeters.
    pub min_trace_space_mm: f64,
    /// Minimum finished PCB drill hole diameter in millimeters.
    pub min_drill_diameter_mm: f64,
    /// Minimum PCB pad/via annular ring width in millimeters.
    pub min_annular_ring_mm: f64,
    /// Minimum solder mask dam (bridge) width between pads in millimeters.
    pub min_solder_mask_dam_mm: f64,
}

/// Measured board and enclosure dimensions (in millimeters) evaluated against a [`DfmProfile`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DfmMetrics {
    /// Minimum measured mechanical/enclosure wall thickness in millimeters.
    pub min_wall_thickness_mm: Option<f64>,
    /// Minimum measured PCB copper trace width in millimeters.
    pub min_trace_width_mm: Option<f64>,
    /// Minimum measured PCB trace-to-trace spacing in millimeters.
    pub min_trace_space_mm: Option<f64>,
    /// Minimum measured finished PCB drill hole diameter in millimeters.
    pub min_drill_diameter_mm: Option<f64>,
    /// Minimum measured PCB annular ring width in millimeters.
    pub min_annular_ring_mm: Option<f64>,
    /// Minimum measured solder mask dam width in millimeters.
    pub min_solder_mask_dam_mm: Option<f64>,
}

impl DfmMetrics {
    /// Validates that every populated measurement is finite and `>= 0.0`.
    pub fn validate(&self) -> FabPackResult<()> {
        for (name, val) in [
            ("min_wall_thickness_mm", self.min_wall_thickness_mm),
            ("min_trace_width_mm", self.min_trace_width_mm),
            ("min_trace_space_mm", self.min_trace_space_mm),
            ("min_drill_diameter_mm", self.min_drill_diameter_mm),
            ("min_annular_ring_mm", self.min_annular_ring_mm),
            ("min_solder_mask_dam_mm", self.min_solder_mask_dam_mm),
        ] {
            if let Some(v) = val
                && (!v.is_finite() || v < 0.0)
            {
                return Err(FabPackError::InvalidRequest {
                    reason: format!("{name} must be a finite number >= 0.0 (got {v})"),
                });
            }
        }
        Ok(())
    }

    /// Merges `other` into `self`, keeping the stricter (smaller) worst-case value for each metric.
    fn merge_min(&mut self, other: &Self) {
        merge_min_opt(&mut self.min_wall_thickness_mm, other.min_wall_thickness_mm);
        merge_min_opt(&mut self.min_trace_width_mm, other.min_trace_width_mm);
        merge_min_opt(&mut self.min_trace_space_mm, other.min_trace_space_mm);
        merge_min_opt(&mut self.min_drill_diameter_mm, other.min_drill_diameter_mm);
        merge_min_opt(&mut self.min_annular_ring_mm, other.min_annular_ring_mm);
        merge_min_opt(
            &mut self.min_solder_mask_dam_mm,
            other.min_solder_mask_dam_mm,
        );
    }
}

/// Summary of discovered non-empty fabrication artifacts inside the inspected directory.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactCompleteness {
    /// Discovered non-empty Gerber copper layer files (relative to `target_dir`).
    pub gerber_copper_files: Vec<String>,
    /// Discovered non-empty Gerber solder mask layer files (relative to `target_dir`).
    pub gerber_mask_files: Vec<String>,
    /// Discovered non-empty Gerber board outline / edge-cuts files (relative to `target_dir`).
    pub gerber_outline_files: Vec<String>,
    /// Discovered non-empty Excellon drill files (relative to `target_dir`).
    pub excellon_files: Vec<String>,
    /// Discovered non-empty valid `ISO-10303-21` STEP 3D model files (relative to `target_dir`).
    pub step_files: Vec<String>,
    /// `true` when at least one copper, solder mask, and outline Gerber file are present.
    pub gerber_complete: bool,
    /// `true` when at least one non-empty Excellon drill file is present.
    pub excellon_complete: bool,
    /// `true` when at least one valid non-empty STEP 3D model file is present.
    pub step_complete: bool,
}

/// Pass/fail verdict for a single DFM rule check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DfmRuleStatus {
    /// Rule passed all requirements for the selected profile.
    Pass,
    /// Rule failed (below threshold, missing measurement, or incomplete artifacts).
    Fail,
}

/// Outcome of a single deterministic DFM rule check.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DfmRuleResult {
    /// Stable snake_case rule identifier.
    pub id: String,
    /// Pass/fail verdict.
    pub status: DfmRuleStatus,
    /// Measured worst-case value when applicable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub measured: Option<f64>,
    /// Minimum required threshold when applicable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub threshold: Option<f64>,
    /// Measurement unit (e.g., `"mm"`), when applicable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
    /// Plain-English explanation of the verdict.
    pub detail: String,
}

/// Request payload for [`run_dfm_check`].
#[derive(Debug, Clone, PartialEq)]
pub struct DfmCheckRequest {
    /// Target fabrication rule profile (`pcbway`, `jlcpcb`, `oshpark`, `generic`).
    pub profile: DfmProfile,
    /// Local workspace or fabrication bundle directory to inspect offline.
    pub target_dir: PathBuf,
    /// Optional explicit path to a JSON [`DfmMetrics`] file.
    pub metrics_path: Option<PathBuf>,
    /// Optional inline [`DfmMetrics`] merged with any discovered offline measurements.
    pub metrics: Option<DfmMetrics>,
    /// Hard `ADR-0014` invariant mirror (`dfm.allow_cloud_upload`); MUST be `false`.
    pub allow_cloud_upload: bool,
}

impl DfmCheckRequest {
    /// Creates an offline-only [`DfmCheckRequest`] for `profile` and `target_dir`.
    #[must_use]
    pub fn new(profile: DfmProfile, target_dir: PathBuf) -> Self {
        Self {
            profile,
            target_dir,
            metrics_path: None,
            metrics: None,
            allow_cloud_upload: false,
        }
    }
}

/// Canonical structured report returned identically by `owo maker dfm check --json`
/// and the `owo_maker_dfm_check` MCP tool.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DfmCheckReport {
    /// Report schema version (`1`).
    pub schema_version: u32,
    /// Hard `ADR-0014` invariant: always `true`.
    pub local_only: bool,
    /// Hard `ADR-0014` invariant: always `false`.
    pub allow_cloud_upload: bool,
    /// Evaluated fabrication profile.
    pub profile: DfmProfile,
    /// Canonicalized local directory inspected.
    pub target_dir: String,
    /// Aggregate pass verdict (`true` iff `failed_rules == 0`).
    pub passed: bool,
    /// Number of rules that passed.
    pub passed_rules: usize,
    /// Number of rules that failed.
    pub failed_rules: usize,
    /// Active threshold table for `profile`.
    pub thresholds: DfmRuleThresholds,
    /// Worst-case measured dimensions merged from local artifacts and metrics inputs.
    pub measured: DfmMetrics,
    /// Discovered Gerber, Excellon, and STEP completeness summary.
    pub artifacts: ArtifactCompleteness,
    /// Ordered per-rule evaluation outcomes.
    pub rules: Vec<DfmRuleResult>,
}

/// Runs deterministic, 100% offline DFM verification for `request`.
///
/// Enforces `dfm.allow_cloud_upload = false`, rejects symlink escapes, `..` traversal,
/// and `/tmp` / `/private/tmp`, inspects local Gerber/Excellon/STEP/`.kicad_pcb`/
/// `printability-report.json`/`dfm-metrics.json` artifacts, and evaluates every rule
/// against the selected [`DfmProfile`].
pub fn run_dfm_check(request: &DfmCheckRequest) -> FabPackResult<DfmCheckReport> {
    if request.allow_cloud_upload {
        return Err(FabPackError::InvalidRequest {
            reason: "ADR-0014 invariant violation: dfm.allow_cloud_upload must be false (zero cloud fab uploads)"
                .to_owned(),
        });
    }

    reject_forbidden_system_temp(&request.target_dir, "target_dir")?;
    let target_meta =
        fs::symlink_metadata(&request.target_dir).map_err(|source| FabPackError::Io {
            context: "inspect DFM target_dir",
            source,
        })?;
    if target_meta.file_type().is_symlink() {
        return Err(FabPackError::InvalidRequest {
            reason: format!(
                "target_dir must not be a symlink: {}",
                request.target_dir.display()
            ),
        });
    }
    if !target_meta.file_type().is_dir() {
        return Err(FabPackError::InvalidRequest {
            reason: format!(
                "target_dir must be an existing directory: {}",
                request.target_dir.display()
            ),
        });
    }

    let canonical_target =
        fs::canonicalize(&request.target_dir).map_err(|source| FabPackError::Io {
            context: "canonicalize DFM target_dir",
            source,
        })?;
    reject_forbidden_system_temp(&canonical_target, "canonical target_dir")?;

    let mut measured = DfmMetrics::default();
    let mut artifacts = ArtifactCompleteness::default();
    let mut visited_entries = 0_usize;

    scan_directory(
        &canonical_target,
        &canonical_target,
        0,
        &mut visited_entries,
        &mut artifacts,
        &mut measured,
    )?;

    if let Some(metrics_path) = &request.metrics_path {
        let explicit_metrics = load_metrics_file(metrics_path)?;
        measured.merge_min(&explicit_metrics);
    }

    if let Some(inline_metrics) = &request.metrics {
        inline_metrics.validate()?;
        measured.merge_min(inline_metrics);
    }

    artifacts.gerber_copper_files.sort();
    artifacts.gerber_mask_files.sort();
    artifacts.gerber_outline_files.sort();
    artifacts.excellon_files.sort();
    artifacts.step_files.sort();
    artifacts.gerber_complete = !artifacts.gerber_copper_files.is_empty()
        && !artifacts.gerber_mask_files.is_empty()
        && !artifacts.gerber_outline_files.is_empty();
    artifacts.excellon_complete = !artifacts.excellon_files.is_empty();
    artifacts.step_complete = !artifacts.step_files.is_empty();

    let thresholds = request.profile.thresholds();
    let rules = evaluate_rules(request.profile, &thresholds, &measured, &artifacts);
    let passed_rules = rules
        .iter()
        .filter(|r| r.status == DfmRuleStatus::Pass)
        .count();
    let failed_rules = rules.len().saturating_sub(passed_rules);

    Ok(DfmCheckReport {
        schema_version: DFM_REPORT_SCHEMA_VERSION,
        local_only: true,
        allow_cloud_upload: false,
        profile: request.profile,
        target_dir: canonical_target.display().to_string(),
        passed: failed_rules == 0,
        passed_rules,
        failed_rules,
        thresholds,
        measured,
        artifacts,
        rules,
    })
}

/// Evaluates all 9 deterministic DFM rules (6 dimensional + 3 artifact completeness).
fn evaluate_rules(
    profile: DfmProfile,
    thresholds: &DfmRuleThresholds,
    measured: &DfmMetrics,
    artifacts: &ArtifactCompleteness,
) -> Vec<DfmRuleResult> {
    let mut rules = Vec::with_capacity(9);

    rules.push(evaluate_min_threshold_rule(
        "min_wall_thickness",
        "minimum wall thickness",
        measured.min_wall_thickness_mm,
        thresholds.min_wall_thickness_mm,
        profile,
    ));
    rules.push(evaluate_min_threshold_rule(
        "pcb_trace_width",
        "PCB trace width",
        measured.min_trace_width_mm,
        thresholds.min_trace_width_mm,
        profile,
    ));
    rules.push(evaluate_min_threshold_rule(
        "pcb_trace_space",
        "PCB trace-to-trace spacing",
        measured.min_trace_space_mm,
        thresholds.min_trace_space_mm,
        profile,
    ));
    rules.push(evaluate_min_threshold_rule(
        "min_drill_diameter",
        "minimum drill diameter",
        measured.min_drill_diameter_mm,
        thresholds.min_drill_diameter_mm,
        profile,
    ));
    rules.push(evaluate_min_threshold_rule(
        "min_annular_ring",
        "minimum annular ring",
        measured.min_annular_ring_mm,
        thresholds.min_annular_ring_mm,
        profile,
    ));
    rules.push(evaluate_min_threshold_rule(
        "min_solder_mask_dam",
        "minimum solder mask dam",
        measured.min_solder_mask_dam_mm,
        thresholds.min_solder_mask_dam_mm,
        profile,
    ));

    let mut missing_gerber = Vec::new();
    if artifacts.gerber_copper_files.is_empty() {
        missing_gerber.push("copper");
    }
    if artifacts.gerber_mask_files.is_empty() {
        missing_gerber.push("solder mask");
    }
    if artifacts.gerber_outline_files.is_empty() {
        missing_gerber.push("board outline");
    }
    rules.push(DfmRuleResult {
        id: "gerber_completeness".to_owned(),
        status: if artifacts.gerber_complete {
            DfmRuleStatus::Pass
        } else {
            DfmRuleStatus::Fail
        },
        measured: None,
        threshold: None,
        unit: None,
        detail: if artifacts.gerber_complete {
            format!(
                "Gerber set complete (copper={}, mask={}, outline={})",
                artifacts.gerber_copper_files.len(),
                artifacts.gerber_mask_files.len(),
                artifacts.gerber_outline_files.len()
            )
        } else {
            format!(
                "incomplete Gerber set: missing {} layer(s)",
                missing_gerber.join(", ")
            )
        },
    });

    rules.push(DfmRuleResult {
        id: "excellon_completeness".to_owned(),
        status: if artifacts.excellon_complete {
            DfmRuleStatus::Pass
        } else {
            DfmRuleStatus::Fail
        },
        measured: None,
        threshold: None,
        unit: None,
        detail: if artifacts.excellon_complete {
            format!(
                "Excellon drill set complete ({} file(s))",
                artifacts.excellon_files.len()
            )
        } else {
            "missing non-empty Excellon drill file (.drl/.xln/.exc)".to_owned()
        },
    });

    rules.push(DfmRuleResult {
        id: "step_completeness".to_owned(),
        status: if artifacts.step_complete {
            DfmRuleStatus::Pass
        } else {
            DfmRuleStatus::Fail
        },
        measured: None,
        threshold: None,
        unit: None,
        detail: if artifacts.step_complete {
            format!(
                "STEP 3D model set complete ({} valid ISO-10303-21 file(s))",
                artifacts.step_files.len()
            )
        } else {
            "missing valid non-empty ISO-10303-21 STEP file (.step/.stp)".to_owned()
        },
    });

    rules
}

/// Evaluates one `measured >= threshold` rule fail-closed.
fn evaluate_min_threshold_rule(
    id: &str,
    label: &str,
    measured: Option<f64>,
    threshold: f64,
    profile: DfmProfile,
) -> DfmRuleResult {
    match measured {
        Some(value) if value.is_finite() && value + FLOAT_EPSILON_MM >= threshold => {
            DfmRuleResult {
                id: id.to_owned(),
                status: DfmRuleStatus::Pass,
                measured: Some(value),
                threshold: Some(threshold),
                unit: Some("mm".to_owned()),
                detail: format!(
                    "{label} {value:.4} mm meets {profile} minimum >= {threshold:.4} mm"
                ),
            }
        }
        Some(value) => DfmRuleResult {
            id: id.to_owned(),
            status: DfmRuleStatus::Fail,
            measured: Some(value),
            threshold: Some(threshold),
            unit: Some("mm".to_owned()),
            detail: format!(
                "{label} {value:.4} mm is below {profile} minimum >= {threshold:.4} mm"
            ),
        },
        None => DfmRuleResult {
            id: id.to_owned(),
            status: DfmRuleStatus::Fail,
            measured: None,
            threshold: Some(threshold),
            unit: Some("mm".to_owned()),
            detail: format!(
                "missing offline measurement for {label} ({profile} requires >= {threshold:.4} mm)"
            ),
        },
    }
}

/// Recursively scans `dir` with strict depth/entry caps and symlink rejection.
fn scan_directory(
    root: &Path,
    dir: &Path,
    depth: usize,
    visited: &mut usize,
    artifacts: &mut ArtifactCompleteness,
    measured: &mut DfmMetrics,
) -> FabPackResult<()> {
    if depth > MAX_SCAN_DEPTH {
        return Err(FabPackError::PackageLayoutViolation {
            reason: format!("DFM scan exceeded maximum directory depth of {MAX_SCAN_DEPTH}"),
        });
    }

    let mut entries = Vec::new();
    for entry_res in fs::read_dir(dir).map_err(|source| FabPackError::Io {
        context: "read directory during offline DFM scan",
        source,
    })? {
        let entry = entry_res.map_err(|source| FabPackError::Io {
            context: "iterate directory during offline DFM scan",
            source,
        })?;
        entries.push(entry.path());
    }
    entries.sort();

    for path in entries {
        *visited += 1;
        if *visited > MAX_SCAN_ENTRIES {
            return Err(FabPackError::PackageLayoutViolation {
                reason: format!("DFM scan exceeded maximum entry cap of {MAX_SCAN_ENTRIES}"),
            });
        }

        let meta = fs::symlink_metadata(&path).map_err(|source| FabPackError::Io {
            context: "inspect entry during offline DFM scan",
            source,
        })?;
        if meta.file_type().is_symlink() {
            return Err(FabPackError::PackageLayoutViolation {
                reason: format!(
                    "symlink rejected during offline DFM scan: {}",
                    path.display()
                ),
            });
        }
        if meta.file_type().is_dir() {
            scan_directory(root, &path, depth + 1, visited, artifacts, measured)?;
            continue;
        }
        if !meta.file_type().is_file() {
            continue;
        }

        inspect_regular_file(root, &path, meta.len(), artifacts, measured)?;
    }

    Ok(())
}

/// Classifies one regular file and extracts any offline DFM measurements.
fn inspect_regular_file(
    root: &Path,
    path: &Path,
    byte_len: u64,
    artifacts: &mut ArtifactCompleteness,
    measured: &mut DfmMetrics,
) -> FabPackResult<()> {
    let rel = path
        .strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/");
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();
    let file_name_lower = file_name.to_ascii_lowercase();
    let ext_lower = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();

    if file_name_lower == DEFAULT_DFM_METRICS_FILENAME {
        let parsed = load_metrics_file(path)?;
        measured.merge_min(&parsed);
        return Ok(());
    }

    if file_name_lower == "printability-report.json" {
        if let Some(wall) = parse_printability_min_wall(path)? {
            merge_min_opt(&mut measured.min_wall_thickness_mm, Some(wall));
        }
        return Ok(());
    }

    if byte_len == 0 {
        return Ok(());
    }

    if ext_lower == "kicad_pcb" {
        let pcb_metrics = parse_kicad_pcb_metrics(path)?;
        measured.merge_min(&pcb_metrics);
        return Ok(());
    }

    if matches!(ext_lower.as_str(), "step" | "stp") {
        if is_valid_step_file(path)? {
            artifacts.step_files.push(rel);
        }
        return Ok(());
    }

    if matches!(ext_lower.as_str(), "drl" | "xln" | "exc")
        || (ext_lower == "txt" && is_excellon_txt_file(path)?)
    {
        artifacts.excellon_files.push(rel);
        if let Some(min_drill) = parse_excellon_min_drill_mm(path)? {
            merge_min_opt(&mut measured.min_drill_diameter_mm, Some(min_drill));
        }
        return Ok(());
    }

    classify_gerber_file(&ext_lower, &file_name_lower, rel, artifacts);
    Ok(())
}

/// Classifies a non-empty file into Gerber copper/mask/outline buckets when its extension matches.
fn classify_gerber_file(
    ext_lower: &str,
    file_name_lower: &str,
    rel: String,
    artifacts: &mut ArtifactCompleteness,
) {
    match ext_lower {
        "gtl" | "gbl" | "g1" | "g2" | "g3" | "g4" => artifacts.gerber_copper_files.push(rel),
        "gts" | "gbs" => artifacts.gerber_mask_files.push(rel),
        "gm1" | "gm2" | "gko" => artifacts.gerber_outline_files.push(rel),
        "gbr" => {
            if file_name_lower.contains("edge_cuts")
                || file_name_lower.contains("edge.cuts")
                || file_name_lower.contains("outline")
                || file_name_lower.contains("profile")
            {
                artifacts.gerber_outline_files.push(rel);
            } else if file_name_lower.contains("mask") {
                artifacts.gerber_mask_files.push(rel);
            } else if file_name_lower.contains("_cu")
                || file_name_lower.contains("-cu")
                || file_name_lower.contains(".cu")
                || file_name_lower.contains("copper")
            {
                artifacts.gerber_copper_files.push(rel);
            }
        }
        _ => {}
    }
}

/// Loads and validates a JSON [`DfmMetrics`] file fail-closed (symlink-safe, parent-checked, size-capped).
pub(crate) fn load_metrics_file(path: &Path) -> FabPackResult<DfmMetrics> {
    validate_clean_path(path, "metrics_path")?;
    reject_forbidden_system_temp(path, "metrics_path")?;
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        let canonical_parent = fs::canonicalize(parent).map_err(|source| FabPackError::Io {
            context: "canonicalize DFM metrics parent directory",
            source,
        })?;
        reject_forbidden_system_temp(&canonical_parent, "metrics_path parent")?;
    }
    let bytes = read_bounded_regular_file(path, MAX_JSON_FILE_BYTES, "read DFM metrics JSON")?;
    let metrics: DfmMetrics =
        serde_json::from_slice(&bytes).map_err(|source| FabPackError::Serialization {
            context: "parse DFM metrics JSON",
            source,
        })?;
    metrics.validate()?;
    Ok(metrics)
}

/// Extracts `worst_min_wall_thickness_mm` from a `printability-report.json` produced by `owo-fab-pack`.
fn parse_printability_min_wall(path: &Path) -> FabPackResult<Option<f64>> {
    let bytes =
        read_bounded_regular_file(path, MAX_JSON_FILE_BYTES, "read printability-report.json")?;
    let report: BambuPrintabilitySummary =
        serde_json::from_slice(&bytes).map_err(|source| FabPackError::Serialization {
            context: "parse printability-report.json",
            source,
        })?;
    let mut min_wall = report
        .worst_min_wall_thickness_mm
        .filter(|v| v.is_finite() && *v >= 0.0);
    for part in &report.parts {
        if let Some(wall) = part
            .min_wall_thickness_mm
            .filter(|v| v.is_finite() && *v >= 0.0)
        {
            merge_min_opt(&mut min_wall, Some(wall));
        }
    }
    Ok(min_wall)
}

/// Streams up to [`MAX_STEP_SCAN_BYTES`] of a `.step`/`.stp` file to verify an `ISO-10303-21;`
/// header and at least one B-Rep shape marker (`MANIFOLD_SOLID_BREP`, `ADVANCED_BREP_SHAPE_REPRESENTATION`,
/// or `CLOSED_SHELL`), supporting large multi-MB OpenCASCADE exports without full buffering.
fn is_valid_step_file(path: &Path) -> FabPackResult<bool> {
    use std::io::{BufRead, BufReader};

    let file = open_verified_regular_file(path, "inspect STEP file")?;
    let mut reader = BufReader::new(file.take(MAX_STEP_SCAN_BYTES));
    let mut line = Vec::new();
    let mut has_header = false;
    let mut has_shape = false;

    loop {
        line.clear();
        let n = reader
            .read_until(b'\n', &mut line)
            .map_err(|source| FabPackError::Io {
                context: "scan STEP file",
                source,
            })?;
        if n == 0 {
            break;
        }
        let text = String::from_utf8_lossy(&line);
        if !has_header && text.contains("ISO-10303-21;") {
            has_header = true;
        }
        if !has_shape
            && (text.contains("MANIFOLD_SOLID_BREP")
                || text.contains("ADVANCED_BREP_SHAPE_REPRESENTATION")
                || text.contains("CLOSED_SHELL"))
        {
            has_shape = true;
        }
        if has_header && has_shape {
            return Ok(true);
        }
    }

    Ok(has_header && has_shape)
}

/// Checks whether a `.txt` file is an Excellon drill file (`M48` header).
fn is_excellon_txt_file(path: &Path) -> FabPackResult<bool> {
    let bytes = read_prefix_regular_file(path, 4096, "inspect candidate Excellon .txt")?;
    let text = String::from_utf8_lossy(&bytes);
    Ok(text.lines().take(16).any(|line| line.trim() == "M48"))
}

/// Parses the minimum positive drill tool diameter (in millimeters) from an Excellon drill file.
fn parse_excellon_min_drill_mm(path: &Path) -> FabPackResult<Option<f64>> {
    let bytes =
        read_bounded_regular_file(path, MAX_EXCELLON_FILE_BYTES, "read Excellon drill file")?;
    let text = String::from_utf8_lossy(&bytes);
    let mut is_inch = false;
    let mut min_drill: Option<f64> = None;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with(';') {
            continue;
        }
        let upper = line.to_ascii_uppercase();
        if upper.starts_with("INCH") || upper == "M72" {
            is_inch = true;
            continue;
        }
        if upper.starts_with("METRIC") || upper == "M71" {
            is_inch = false;
            continue;
        }
        if let Some(rest) = upper.strip_prefix('T')
            && rest.bytes().next().is_some_and(|b| b.is_ascii_digit())
            && let Some((_, diam_part)) = rest.split_once('C')
        {
            let diam_token: String = diam_part
                .chars()
                .take_while(|c| c.is_ascii_digit() || *c == '.')
                .collect();
            if let Ok(raw_val) = diam_token.parse::<f64>()
                && raw_val.is_finite()
                && raw_val > 0.0
            {
                let mm = if is_inch { raw_val * 25.4 } else { raw_val };
                merge_min_opt(&mut min_drill, Some(mm));
            }
        }
    }

    Ok(min_drill)
}

/// Extracts offline PCB metrics (`trace width`, `trace space`, `drill`, `annular ring`, `solder mask dam`)
/// from a KiCad `.kicad_pcb` S-expression file using `owo_cad_core::sexpr`.
fn parse_kicad_pcb_metrics(path: &Path) -> FabPackResult<DfmMetrics> {
    let bytes = read_bounded_regular_file(path, MAX_KICAD_PCB_BYTES, "read .kicad_pcb")?;
    let text = String::from_utf8(bytes).map_err(|_| FabPackError::PackageLayoutViolation {
        reason: format!("KiCad PCB file `{}` is not valid UTF-8", path.display()),
    })?;
    let root = parse_sexpr(&text).map_err(|err| FabPackError::PackageLayoutViolation {
        reason: format!("failed to parse KiCad PCB `{}`: {err}", path.display()),
    })?;

    let mut metrics = DfmMetrics::default();
    walk_kicad_pcb_sexpr(&root, &mut metrics);
    Ok(metrics)
}

/// Walks a parsed `.kicad_pcb` S-expression tree to collect worst-case DFM dimensions.
fn walk_kicad_pcb_sexpr(node: &Sexpr, metrics: &mut DfmMetrics) {
    match node.head() {
        Some("segment" | "arc") => {
            if let Some(w) = node.child_f64("width").filter(|v| *v > 0.0) {
                merge_min_opt(&mut metrics.min_trace_width_mm, Some(w));
            }
        }
        Some("via") => {
            let size = node.child_f64("size").filter(|v| *v > 0.0);
            let drill = node.child_f64("drill").filter(|v| *v > 0.0);
            if let Some(d) = drill {
                merge_min_opt(&mut metrics.min_drill_diameter_mm, Some(d));
            }
            if let (Some(s), Some(d)) = (size, drill) {
                let ring = ((s - d) * 0.5).max(0.0);
                merge_min_opt(&mut metrics.min_annular_ring_mm, Some(ring));
            }
        }
        Some("pad") => {
            let is_npth = node.items().get(2).and_then(Sexpr::as_str) == Some("np_thru_hole");
            let drill = parse_pad_drill_mm(node);
            let size = parse_pad_min_size_mm(node);
            if let Some(d) = drill {
                merge_min_opt(&mut metrics.min_drill_diameter_mm, Some(d));
                if !is_npth && let Some(s) = size {
                    let ring = ((s - d) * 0.5).max(0.0);
                    merge_min_opt(&mut metrics.min_annular_ring_mm, Some(ring));
                }
            }
        }
        Some("setup") => {
            if let Some(mask_dam) = node.child_f64("solder_mask_min_width").filter(|v| *v > 0.0) {
                merge_min_opt(&mut metrics.min_solder_mask_dam_mm, Some(mask_dam));
            }
        }
        Some("net_class") => {
            if let Some(clearance) = node.child_f64("clearance").filter(|v| *v > 0.0) {
                merge_min_opt(&mut metrics.min_trace_space_mm, Some(clearance));
            }
            if let Some(track) = node.child_f64("trace_width").filter(|v| *v > 0.0) {
                merge_min_opt(&mut metrics.min_trace_width_mm, Some(track));
            }
        }
        Some("clearance") => {
            if let Some(clearance) = node
                .items()
                .get(1)
                .and_then(Sexpr::as_f64)
                .filter(|v| *v > 0.0)
            {
                merge_min_opt(&mut metrics.min_trace_space_mm, Some(clearance));
            }
        }
        _ => {}
    }

    for child in node.items() {
        if matches!(child, Sexpr::List { .. }) {
            walk_kicad_pcb_sexpr(child, metrics);
        }
    }
}

/// Extracts the minimum numeric drill diameter from a KiCad `(pad ... (drill ...))` node.
fn parse_pad_drill_mm(pad_node: &Sexpr) -> Option<f64> {
    let drill_node = pad_node.find_child("drill")?;
    drill_node
        .items()
        .iter()
        .skip(1)
        .filter_map(Sexpr::as_f64)
        .filter(|v| *v > 0.0)
        .reduce(f64::min)
}

/// Extracts the smaller of `(size X Y)` from a KiCad `(pad ... (size X Y))` node.
fn parse_pad_min_size_mm(pad_node: &Sexpr) -> Option<f64> {
    let size_node = pad_node.find_child("size")?;
    size_node
        .items()
        .iter()
        .skip(1)
        .filter_map(Sexpr::as_f64)
        .filter(|v| *v > 0.0)
        .reduce(f64::min)
}

/// Opens a regular non-symlink file fail-closed.
fn open_verified_regular_file(path: &Path, context: &'static str) -> FabPackResult<File> {
    let meta = fs::symlink_metadata(path).map_err(|source| FabPackError::Io { context, source })?;
    if meta.file_type().is_symlink() {
        return Err(FabPackError::PackageLayoutViolation {
            reason: format!("symlink rejected while reading `{}`", path.display()),
        });
    }
    if !meta.file_type().is_file() {
        return Err(FabPackError::PackageLayoutViolation {
            reason: format!("expected regular file at `{}`", path.display()),
        });
    }
    File::open(path).map_err(|source| FabPackError::Io { context, source })
}

/// Reads a regular non-symlink file up to `max_bytes`, failing closed if oversized.
fn read_bounded_regular_file(
    path: &Path,
    max_bytes: u64,
    context: &'static str,
) -> FabPackResult<Vec<u8>> {
    let file = open_verified_regular_file(path, context)?;
    let mut bytes = Vec::new();
    // saturating_add - read one extra byte to detect files exceeding max_bytes without overflow.
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|source| FabPackError::Io { context, source })?;
    if (bytes.len() as u64) > max_bytes {
        return Err(FabPackError::PackageLayoutViolation {
            reason: format!(
                "file `{}` exceeds maximum size of {max_bytes} bytes",
                path.display()
            ),
        });
    }
    Ok(bytes)
}

/// Reads at most `prefix_bytes` from a regular non-symlink file.
fn read_prefix_regular_file(
    path: &Path,
    prefix_bytes: u64,
    context: &'static str,
) -> FabPackResult<Vec<u8>> {
    let file = open_verified_regular_file(path, context)?;
    let mut bytes = Vec::new();
    file.take(prefix_bytes)
        .read_to_end(&mut bytes)
        .map_err(|source| FabPackError::Io { context, source })?;
    Ok(bytes)
}

/// Updates `slot` with the minimum of `slot` and `candidate`.
fn merge_min_opt(slot: &mut Option<f64>, candidate: Option<f64>) {
    if let Some(val) = candidate.filter(|v| v.is_finite()) {
        *slot = Some(slot.map_or(val, |cur| cur.min(val)));
    }
}

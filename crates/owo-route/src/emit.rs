//! Deterministic `layout.lock.json` and KiCad 10 `.kicad_pcb` / project bundle emission.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use owo_cad_core::emit::{EmittedProjectBundle, emit_project_bundle};
use owo_cad_core::ir::{DesignIr, DrcConfig, OWO_CUSTOM_LIBRARY_NAME};
use owo_cad_core::linter::LintReport;
use owo_cad_fs::{atomic_write_private, ensure_private_dir};
use serde_json::{Map, Value, json};

use crate::error::{RouteError, RouteResult};
use crate::router::RouteOutput;
use crate::spec::{NetClassSpec, validate_safe_leaf_name};

/// Default KiCad 10 schematic bus width in mils.
const KICAD_BUS_WIDTH_MILS: u32 = 12;
/// Default KiCad 10 schematic wire width in mils.
const KICAD_WIRE_WIDTH_MILS: u32 = 6;
/// Default KiCad 10 differential-pair via spacing in millimeters.
const KICAD_DIFF_PAIR_VIA_GAP_MM: f64 = 0.25;
/// Default KiCad 10 microvia outer diameter in millimeters (unused when microvias disabled).
const KICAD_MICROVIA_DIAMETER_MM: f64 = 0.5;
/// Default KiCad 10 microvia drill diameter in millimeters (unused when microvias disabled).
const KICAD_MICROVIA_DRILL_MM: f64 = 0.1;
/// Default KiCad 10 `"Default"` netclass priority (`i32::MAX`, lowest precedence).
const KICAD_DEFAULT_CLASS_PRIORITY: i64 = 2_147_483_647;
/// Default KiCad 10 `Default` netclass track width in millimeters.
const KICAD_DEFAULT_TRACK_WIDTH_MM: f64 = 0.15;
/// KiCad 10 `net_settings.meta.version` schema revision.
const KICAD_NET_SETTINGS_META_VERSION: u32 = 4;

/// Deterministic in-memory artifacts produced from a [`RouteOutput`].
#[derive(Debug, Clone)]
pub struct RoutedArtifacts {
    /// Deterministic sorted `layout.lock.json` contents.
    pub lockfile_json: String,
    /// Complete matched KiCad 10 project bundle (`.kicad_sch`, `.kicad_pcb`, `.kicad_pro`, `.kicad_dru`, libs).
    pub bundle: EmittedProjectBundle,
    /// OwO 7-Rule lint report captured on the routed design.
    pub lint_report: LintReport,
}

/// Filesystem paths written atomically by [`write_routed_project`].
#[derive(Debug, Clone)]
pub struct WrittenProjectPaths {
    /// Path to `layout.lock.json`.
    pub lockfile_path: PathBuf,
    /// Path to `<project>.kicad_sch`.
    pub sch_path: PathBuf,
    /// Path to `<project>.kicad_pcb`.
    pub pcb_path: PathBuf,
    /// Path to `<project>.kicad_pro`.
    pub pro_path: PathBuf,
    /// Path to `<project>.kicad_dru`.
    pub dru_path: PathBuf,
    /// Map of footprint name to written `.kicad_mod` path.
    pub footprint_paths: BTreeMap<String, PathBuf>,
}

/// Builds a single KiCad 10 `net_settings.classes` JSON object (`RULE-027`).
fn build_kicad_net_class_json(
    name: &str,
    priority: i64,
    clearance_mm: f64,
    track_width_mm: f64,
    via_diameter_mm: f64,
    via_drill_mm: f64,
    drc: &DrcConfig,
) -> Value {
    json!({
        "bus_width": KICAD_BUS_WIDTH_MILS,
        "clearance": clearance_mm,
        "diff_pair_gap": drc.diff_pair_gap_mm,
        "diff_pair_via_gap": KICAD_DIFF_PAIR_VIA_GAP_MM,
        "diff_pair_width": drc.diff_pair_width_mm,
        "line_style": 0,
        "microvia_diameter": KICAD_MICROVIA_DIAMETER_MM,
        "microvia_drill": KICAD_MICROVIA_DRILL_MM,
        "name": name,
        "pcb_color": "rgba(0, 0, 0, 0.000)",
        "priority": priority,
        "schematic_color": "rgba(0, 0, 0, 0.000)",
        "track_width": track_width_mm,
        "via_diameter": via_diameter_mm,
        "via_drill": via_drill_mm,
        "wire_width": KICAD_WIRE_WIDTH_MILS
    })
}

/// Injects dynamic KiCad 10 `net_settings` (`Default` + all declared net classes & exact assignments) into `.kicad_pro`.
///
/// Without an explicit `net_settings.classes` block in `.kicad_pro`, KiCad 10 applies its built-in
/// `0.20 mm` Default netclass clearance, which falsely flags PCBWay `0.10–0.15 mm` clearances and
/// `90 Ohm` USB 2.0 `0.24/0.15 mm` differential pairs.
fn enrich_kicad_pro_with_net_settings(
    pro_json: &str,
    design: &DesignIr,
    net_classes: &[NetClassSpec],
) -> RouteResult<String> {
    let mut root: Value = serde_json::from_str(pro_json).map_err(|source| RouteError::Json {
        context: "parsing emitted .kicad_pro JSON".to_owned(),
        source,
    })?;
    let drc = &design.drc_rules;

    let mut classes = Vec::with_capacity(net_classes.len() + 1);
    classes.push(build_kicad_net_class_json(
        "Default",
        KICAD_DEFAULT_CLASS_PRIORITY,
        drc.min_clearance_mm,
        KICAD_DEFAULT_TRACK_WIDTH_MM,
        drc.min_drill_mm + 2.0 * drc.min_annular_ring_mm,
        drc.min_drill_mm,
        drc,
    ));

    let mut sorted_classes: Vec<&NetClassSpec> = net_classes.iter().collect();
    sorted_classes.sort_by(|a, b| a.name.cmp(&b.name));
    let mut declared_names = std::collections::BTreeSet::new();
    for (idx, net_class) in sorted_classes.into_iter().enumerate() {
        if net_class.name == "Default" {
            continue;
        }
        declared_names.insert(net_class.name.as_str());
        classes.push(build_kicad_net_class_json(
            &net_class.name,
            (idx as i64) + 1,
            net_class.clearance_mm,
            net_class.width_mm,
            net_class.via_size_mm,
            net_class.via_drill_mm,
            drc,
        ));
    }

    let mut assignments = Map::new();
    for (net_name, net_def) in &design.nets {
        if let Some(nc_name) = &net_def.net_class
            && declared_names.contains(nc_name.as_str())
        {
            assignments.insert(net_name.clone(), json!([nc_name]));
        }
    }

    let net_settings = json!({
        "classes": classes,
        "meta": {
            "version": KICAD_NET_SETTINGS_META_VERSION
        },
        "net_colors": null,
        "netclass_assignments": if assignments.is_empty() { Value::Null } else { Value::Object(assignments) },
        "netclass_patterns": []
    });

    if let Some(obj) = root.as_object_mut() {
        obj.insert("net_settings".to_owned(), net_settings);
    }
    let mut rendered = serde_json::to_string_pretty(&root).map_err(|source| RouteError::Json {
        context: "serializing enriched .kicad_pro JSON".to_owned(),
        source,
    })?;
    rendered.push('\n');
    Ok(rendered)
}

/// Renders deterministic `layout.lock.json` and KiCad 10 project bundle strings from `output`.
pub fn emit_routed_artifacts(output: &RouteOutput) -> RouteResult<RoutedArtifacts> {
    let lockfile_json = output.lockfile.to_deterministic_json()?;
    let mut bundle = emit_project_bundle(&output.design)?;
    bundle.pro =
        enrich_kicad_pro_with_net_settings(&bundle.pro, &output.design, &output.net_classes)?;
    Ok(RoutedArtifacts {
        lockfile_json,
        bundle,
        lint_report: output.lint_report.clone(),
    })
}

/// Atomically writes `layout.lock.json` and the full KiCad 10 project bundle to `output_dir` via `owo-cad-fs`.
pub fn write_routed_project(
    output: &RouteOutput,
    output_dir: &Path,
) -> RouteResult<WrittenProjectPaths> {
    // Pre-validate all leaf names before touching the filesystem (`PROG-064`).
    validate_safe_leaf_name(&output.design.project_name, "design.project_name")?;
    for fp_name in output.design.footprints.values().map(|fp| fp.name.as_str()) {
        validate_safe_leaf_name(fp_name, "design.footprints.name")?;
    }

    let artifacts = emit_routed_artifacts(output)?;
    ensure_private_dir(output_dir)?;
    let fp_dir = output_dir.join(format!("{OWO_CUSTOM_LIBRARY_NAME}.pretty"));
    ensure_private_dir(&fp_dir)?;

    let project = &output.design.project_name;
    let lockfile_path = atomic_write_private(
        output_dir,
        "layout.lock.json",
        artifacts.lockfile_json.as_bytes(),
    )?;
    let sch_path = atomic_write_private(
        output_dir,
        format!("{project}.kicad_sch"),
        artifacts.bundle.sch.as_bytes(),
    )?;
    let pcb_path = atomic_write_private(
        output_dir,
        format!("{project}.kicad_pcb"),
        artifacts.bundle.pcb.as_bytes(),
    )?;
    let pro_path = atomic_write_private(
        output_dir,
        format!("{project}.kicad_pro"),
        artifacts.bundle.pro.as_bytes(),
    )?;
    let dru_path = atomic_write_private(
        output_dir,
        format!("{project}.kicad_dru"),
        artifacts.bundle.dru.as_bytes(),
    )?;
    atomic_write_private(
        output_dir,
        "sym-lib-table",
        artifacts.bundle.sym_lib_table.as_bytes(),
    )?;
    atomic_write_private(
        output_dir,
        "fp-lib-table",
        artifacts.bundle.fp_lib_table.as_bytes(),
    )?;
    atomic_write_private(
        output_dir,
        format!("{OWO_CUSTOM_LIBRARY_NAME}.kicad_sym"),
        artifacts.bundle.sym_lib.as_bytes(),
    )?;

    let mut footprint_paths = BTreeMap::new();
    for (fp_name, fp_sexpr) in &artifacts.bundle.footprints {
        let written =
            atomic_write_private(&fp_dir, format!("{fp_name}.kicad_mod"), fp_sexpr.as_bytes())?;
        footprint_paths.insert(fp_name.clone(), written);
    }

    Ok(WrittenProjectPaths {
        lockfile_path,
        sch_path,
        pcb_path,
        pro_path,
        dru_path,
        footprint_paths,
    })
}

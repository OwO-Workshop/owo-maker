//! ECAD MCP tool handlers (`ecad_inspect`, `ecad_test_connections`, `ecad_route`, `ecad_check_drc`, `ecad_export`).

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use owo_cad_core::connectivity::{evaluate_connectivity_with_base_dir, parse_connectivity_suite};
use owo_cad_core::ir::{DesignIr, parse_kicad_netlist, parse_kicad_pcb, parse_kicad_sch};
use owo_cad_core::linter::{LintConfig, lint_design};
use owo_kicad_compiler::{
    BomExportOptions, BomRow, FabNotesSpec, JobsetRunOptions, KicadRunner, KicadRunnerConfig,
    PcbWayCamRequest, RenderBoardOptions, RenderQuality, RenderSide,
};
use owo_route::{LayoutLockfile, route_layout_toml, write_routed_project};
use serde_json::{Map, Value, json};

use crate::ServerConfig;
use crate::dispatch::ToolDomainError;
use crate::manifest::{BoardManifest, DEFAULT_BOARD_MANIFEST_RELPATH, parse_board_manifest_str};

use super::mcad_fab::parse_opt_typed;
use super::{
    MAX_HIERARCHICAL_SHEETS, opt_bool, opt_clean_path, opt_str, opt_u32, read_bounded_utf8_file,
    req_str, resolve_clean_path, resolve_manifest_workspace_path, resolve_path_array,
    resolve_path_buf, to_json_value, validate_safe_leaf_segment,
};

pub(super) fn load_board_manifest(workspace_root: &Path) -> Result<BoardManifest, ToolDomainError> {
    let manifest_path = resolve_clean_path(
        DEFAULT_BOARD_MANIFEST_RELPATH,
        workspace_root,
        "board_manifest",
    )?;
    let raw = read_bounded_utf8_file(&manifest_path, "hardware/owo-board.toml")?;
    parse_board_manifest_str(&raw)
}

/// Reads and parses `initial_paths`, recursively expanding any hierarchical KiCad 10 sub-sheets
/// declared via `(sheet ... (property "Sheetfile" "..."))` in deterministic order with cycle,
/// symlink, and sheet-count protection.
fn load_hierarchical_sch_texts(
    initial_paths: &[PathBuf],
    workspace_root: &Path,
) -> Result<Vec<(PathBuf, String, owo_cad_core::ir::ParsedSchematic)>, ToolDomainError> {
    let mut visited = BTreeSet::new();
    let mut queued = BTreeSet::new();
    let mut queue: Vec<PathBuf> = Vec::with_capacity(initial_paths.len());
    for p in initial_paths {
        if queued.insert(p.clone()) {
            queue.push(p.clone());
        }
    }
    let mut loaded = Vec::new();
    let mut cursor = 0;

    while cursor < queue.len() {
        let path = queue[cursor].clone();
        cursor += 1;

        // Inspect lstat before canonicalize so symlinks are never silently deduplicated away.
        let meta = fs::symlink_metadata(&path).map_err(|err| {
            ToolDomainError::new(
                "IO_ERROR",
                format!("failed to inspect schematic `{}`: {err}", path.display()),
            )
        })?;
        if meta.file_type().is_symlink() {
            return Err(ToolDomainError::new(
                "SYMLINK_REJECTED",
                format!("schematic `{}` must not be a symlink", path.display()),
            ));
        }

        let canonical_key = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
        if !visited.insert(canonical_key) {
            continue;
        }
        if visited.len() > MAX_HIERARCHICAL_SHEETS {
            return Err(ToolDomainError::new(
                "ECAD_SHEET_LIMIT",
                format!("schematic hierarchy exceeded maximum of {MAX_HIERARCHICAL_SHEETS} sheets"),
            ));
        }
        let text = read_bounded_utf8_file(&path, "schematic file")?;
        let parsed = parse_kicad_sch(&text).map_err(|err| {
            ToolDomainError::new(
                "ECAD_PARSE_ERROR",
                format!("failed to parse schematic `{}`: {err}", path.display()),
            )
        })?;
        if let Some(parent_dir) = path.parent() {
            for sub in &parsed.sheets {
                let leaf = validate_safe_leaf_segment(&sub.file, "hierarchical Sheetfile")?;
                if !leaf.ends_with(".kicad_sch") {
                    return Err(ToolDomainError::new(
                        "INVALID_PATH",
                        format!("hierarchical Sheetfile `{leaf}` must end with `.kicad_sch`"),
                    ));
                }
                let sub_path = parent_dir.join(leaf);
                let clean_sub =
                    resolve_path_buf(&sub_path, workspace_root, "hierarchical sub-sheet")?;
                if queued.insert(clean_sub.clone()) {
                    queue.push(clean_sub);
                }
            }
        }
        loaded.push((path, text, parsed));
    }

    Ok(loaded)
}

/// Loads all hierarchical schematics plus `pcb_path` into a unified [`DesignIr`] (`RULE-027`).
pub(super) fn load_design_ir_from_sheets(
    sch_paths: &[PathBuf],
    pcb_path: &Path,
    workspace_root: &Path,
) -> Result<DesignIr, ToolDomainError> {
    let loaded_sheets = load_hierarchical_sch_texts(sch_paths, workspace_root)?;
    let sch_texts: Vec<String> = loaded_sheets.into_iter().map(|(_, text, _)| text).collect();
    let pcb_text = read_bounded_utf8_file(pcb_path, "PCB file")?;
    let refs: Vec<&str> = sch_texts.iter().map(String::as_str).collect();
    DesignIr::from_kicad_sheets(&refs, &pcb_text).map_err(|err| {
        ToolDomainError::new(
            "ECAD_IR_ERROR",
            format!("failed to load DesignIr from schematics + PCB: {err}"),
        )
    })
}

/// Fills missing ECAD schematic/PCB/connectivity-test paths from a named `hardware/owo-board.toml`
/// target, strictly confining every resolved manifest path inside `workspace_root` (`RULE-027`).
pub(super) fn apply_ecad_target_paths(
    args: &Value,
    workspace_root: &Path,
    sch_paths: &mut Vec<PathBuf>,
    pcb_path: &mut Option<PathBuf>,
    suite_path: Option<&mut Option<PathBuf>>,
    populate_sch: bool,
    populate_pcb: bool,
) -> Result<(), ToolDomainError> {
    let Some(target_name) = opt_str(args, "target") else {
        return Ok(());
    };
    let manifest = load_board_manifest(workspace_root)?;
    let ecad = manifest.ecad_target(target_name)?;
    if let Some(suite_slot) = suite_path
        && suite_slot.is_none()
    {
        *suite_slot = Some(resolve_manifest_workspace_path(
            workspace_root,
            &ecad.connectivity_tests,
            "manifest.ecad.connectivity_tests",
        )?);
    }
    if populate_sch && sch_paths.is_empty() {
        for rel in &ecad.sch_paths {
            sch_paths.push(resolve_manifest_workspace_path(
                workspace_root,
                rel,
                "manifest.ecad.sch_paths",
            )?);
        }
    }
    if populate_pcb && pcb_path.is_none() {
        *pcb_path = Some(resolve_manifest_workspace_path(
            workspace_root,
            &ecad.pcb,
            "manifest.ecad.pcb",
        )?);
    }
    Ok(())
}

pub(super) fn collect_sch_paths(
    args: &Value,
    workspace_root: &Path,
) -> Result<Vec<PathBuf>, ToolDomainError> {
    let mut out = Vec::new();
    if let Some(single) = opt_clean_path(args, "sch_path", workspace_root, "sch_path")? {
        out.push(single);
    }
    out.extend(resolve_path_array(
        args,
        "sch_paths",
        workspace_root,
        "sch_paths",
    )?);
    Ok(out)
}

pub(super) fn handle_ecad_inspect(
    args: &Value,
    config: &ServerConfig,
) -> Result<Value, ToolDomainError> {
    let mut sch_paths = collect_sch_paths(args, &config.workspace_root)?;
    let mut pcb_path = opt_clean_path(args, "pcb_path", &config.workspace_root, "pcb_path")?;
    apply_ecad_target_paths(
        args,
        &config.workspace_root,
        &mut sch_paths,
        &mut pcb_path,
        None,
        true,
        true,
    )?;
    if sch_paths.is_empty() && pcb_path.is_none() {
        return Err(ToolDomainError::new(
            "INVALID_INPUT",
            "ecad_inspect requires 'target' or at least one of 'sch_path', 'sch_paths', or 'pcb_path'",
        ));
    }

    let loaded_sheets = load_hierarchical_sch_texts(&sch_paths, &config.workspace_root)?;
    let mut sch_texts = Vec::with_capacity(loaded_sheets.len());
    let mut sch_summaries = Vec::with_capacity(loaded_sheets.len());
    for (path, text, parsed) in loaded_sheets {
        sch_summaries.push(json!({
            "path": path.display().to_string(),
            "version": parsed.version,
            "project_name": parsed.project_name,
            "title": parsed.title,
            "component_count": parsed.components.len(),
            "net_count": parsed.nets.len(),
            "sub_sheet_count": parsed.sheets.len(),
            "no_connect_count": parsed.no_connects.len(),
        }));
        sch_texts.push(text);
    }

    let mut pcb_text_opt = None;
    let mut pcb_summary = Value::Null;
    if let Some(ref pcb) = pcb_path {
        let text = read_bounded_utf8_file(pcb, "PCB file")?;
        let parsed = parse_kicad_pcb(&text).map_err(|err| {
            ToolDomainError::new(
                "ECAD_PARSE_ERROR",
                format!("failed to parse PCB `{}`: {err}", pcb.display()),
            )
        })?;
        pcb_summary = json!({
            "path": pcb.display().to_string(),
            "version": parsed.version,
            "footprint_count": parsed.footprints.len(),
            "net_count": parsed.nets.len(),
            "track_count": parsed.tracks.len(),
            "arc_count": parsed.arcs.len(),
            "via_count": parsed.vias.len(),
            "zone_count": parsed.zones.len(),
            "keepout_count": parsed.keepouts.len(),
            "edge_cut_segments": parsed.edge_cuts.len(),
        });
        pcb_text_opt = Some(text);
    }

    let run_linter = opt_bool(args, "run_linter", true);
    let lint_report = if run_linter
        && !sch_texts.is_empty()
        && let Some(ref pcb_text) = pcb_text_opt
    {
        let refs: Vec<&str> = sch_texts.iter().map(String::as_str).collect();
        let design = DesignIr::from_kicad_sheets(&refs, pcb_text).map_err(|err| {
            ToolDomainError::new(
                "ECAD_IR_ERROR",
                format!("failed to assemble DesignIr for lint: {err}"),
            )
        })?;
        let report = lint_design(&design, &LintConfig::owo_defaults());
        Some(to_json_value(&report, "lint_report")?)
    } else {
        None
    };

    Ok(json!({
        "schematics": sch_summaries,
        "pcb": pcb_summary,
        "lint_report": lint_report,
    }))
}

/// Tool 3: `ecad_test_connections` — evaluates `connectivity-tests.toml` + optional `kicad-cli sch erc`
/// using either a named target from `hardware/owo-board.toml` or explicit paths.
pub(super) fn handle_ecad_test_connections(
    args: &Value,
    config: &ServerConfig,
) -> Result<Value, ToolDomainError> {
    let mut suite_path_opt = opt_clean_path(
        args,
        "connectivity_tests_path",
        &config.workspace_root,
        "connectivity_tests_path",
    )?;
    let mut sch_paths = collect_sch_paths(args, &config.workspace_root)?;
    let mut pcb_path = opt_clean_path(args, "pcb_path", &config.workspace_root, "pcb_path")?;
    let netlist_path =
        opt_clean_path(args, "netlist_path", &config.workspace_root, "netlist_path")?;
    let run_erc = opt_bool(args, "run_erc", false);

    apply_ecad_target_paths(
        args,
        &config.workspace_root,
        &mut sch_paths,
        &mut pcb_path,
        Some(&mut suite_path_opt),
        netlist_path.is_none() || run_erc,
        netlist_path.is_none(),
    )?;

    let suite_path = suite_path_opt.ok_or_else(|| {
        ToolDomainError::new(
            "INVALID_INPUT",
            "ecad_test_connections requires either 'target' or 'connectivity_tests_path'",
        )
    })?;
    let suite_toml = read_bounded_utf8_file(&suite_path, "connectivity-tests.toml")?;
    let suite = parse_connectivity_suite(&suite_toml).map_err(|err| {
        ToolDomainError::new(
            "CONNECTIVITY_PARSE_ERROR",
            format!("failed to parse `{}`: {err}", suite_path.display()),
        )
    })?;

    let netlist = if let Some(ref net_path) = netlist_path {
        let net_text = read_bounded_utf8_file(net_path, "netlist file")?;
        parse_kicad_netlist(&net_text).map_err(|err| {
            ToolDomainError::new(
                "NETLIST_PARSE_ERROR",
                format!("failed to parse netlist `{}`: {err}", net_path.display()),
            )
        })?
    } else if !sch_paths.is_empty()
        && let Some(ref pcb) = pcb_path
    {
        let design = load_design_ir_from_sheets(&sch_paths, pcb, &config.workspace_root)?;
        design.to_netlist_snapshot().map_err(|err| {
            ToolDomainError::new(
                "ECAD_NETLIST_ERROR",
                format!("failed to derive netlist snapshot: {err}"),
            )
        })?
    } else {
        return Err(ToolDomainError::new(
            "INVALID_INPUT",
            "ecad_test_connections requires 'target', 'netlist_path', or ('sch_path'/'sch_paths' + 'pcb_path')",
        ));
    };

    let conn_report =
        evaluate_connectivity_with_base_dir(&suite, &netlist, Some(&config.workspace_root))
            .map_err(|err| {
                ToolDomainError::new(
                    "CONNECTIVITY_EVAL_ERROR",
                    format!("connectivity evaluation failed: {err}"),
                )
            })?;

    let erc_report = if run_erc {
        let primary_sch = sch_paths.first().ok_or_else(|| {
            ToolDomainError::new(
                "INVALID_INPUT",
                "run_erc: true requires 'sch_path' or 'sch_paths'",
            )
        })?;
        let runner =
            KicadRunner::discover(KicadRunnerConfig::for_workspace(&config.workspace_root))
                .map_err(|err| ToolDomainError::new("KICAD_UNAVAILABLE", err.to_string()))?;
        let erc = runner
            .run_sch_erc(primary_sch)
            .map_err(|err| ToolDomainError::new("KICAD_ERC_ERROR", err.to_string()))?;
        Some(erc)
    } else {
        None
    };

    let passed = conn_report.passed && erc_report.as_ref().is_none_or(|erc| erc.is_clean());
    Ok(json!({
        "passed": passed,
        "connectivity_report": to_json_value(&conn_report, "connectivity_report")?,
        "erc_report": erc_report.as_ref().map(|r| to_json_value(r, "erc_report")).transpose()?,
    }))
}

/// Tool 4: `ecad_route` — pure-Rust 3-stage octilinear PCB routing and atomic KiCad 10 emission.
pub(super) fn handle_ecad_route(
    args: &Value,
    config: &ServerConfig,
) -> Result<Value, ToolDomainError> {
    let layout_path = resolve_clean_path(
        req_str(args, "layout_toml_path")?,
        &config.workspace_root,
        "layout_toml_path",
    )?;
    let output_dir = resolve_clean_path(
        req_str(args, "output_dir")?,
        &config.workspace_root,
        "output_dir",
    )?;
    let existing_lock = match opt_clean_path(
        args,
        "existing_lock_path",
        &config.workspace_root,
        "existing_lock_path",
    )? {
        Some(lock_path) => {
            let lock_json = read_bounded_utf8_file(&lock_path, "existing layout.lock.json")?;
            let lock: LayoutLockfile = serde_json::from_str(&lock_json).map_err(|err| {
                ToolDomainError::new(
                    "LOCKFILE_PARSE_ERROR",
                    format!(
                        "failed to parse existing lockfile `{}`: {err}",
                        lock_path.display()
                    ),
                )
            })?;
            Some(lock)
        }
        None => None,
    };

    let layout_toml = read_bounded_utf8_file(&layout_path, "layout.toml")?;
    let routed = route_layout_toml(&layout_toml, existing_lock.as_ref())
        .map_err(|err| ToolDomainError::new("ECAD_ROUTE_ERROR", err.to_string()))?;
    let written = write_routed_project(&routed, &output_dir)
        .map_err(|err| ToolDomainError::new("ECAD_WRITE_ERROR", err.to_string()))?;

    Ok(json!({
        "project_name": routed.design.project_name,
        "replayed_stage12_nets": routed.replayed_stage12_nets,
        "metrics": to_json_value(&routed.lockfile.metrics, "routing_metrics")?,
        "lint_report": to_json_value(&routed.lint_report, "lint_report")?,
        "written_paths": {
            "lockfile_path": written.lockfile_path.display().to_string(),
            "sch_path": written.sch_path.display().to_string(),
            "pcb_path": written.pcb_path.display().to_string(),
            "pro_path": written.pro_path.display().to_string(),
            "dru_path": written.dru_path.display().to_string(),
            "footprint_count": written.footprint_paths.len(),
        },
    }))
}

/// Tool 5: `ecad_check_drc` — runs `kicad-cli pcb drc` (read-only temp copy by default; mutating
/// when `save_board: true`) plus optional OwO 7-Rule lint (resolving hierarchical sub-sheets).
pub(super) fn handle_ecad_check_drc(
    args: &Value,
    config: &ServerConfig,
) -> Result<Value, ToolDomainError> {
    let mut pcb_path_opt = opt_clean_path(args, "pcb_path", &config.workspace_root, "pcb_path")?;
    let mut sch_paths = collect_sch_paths(args, &config.workspace_root)?;
    apply_ecad_target_paths(
        args,
        &config.workspace_root,
        &mut sch_paths,
        &mut pcb_path_opt,
        None,
        true,
        true,
    )?;
    let pcb_path = pcb_path_opt.ok_or_else(|| {
        ToolDomainError::new(
            "INVALID_INPUT",
            "ecad_check_drc requires either 'target' or 'pcb_path'",
        )
    })?;
    let save_board = opt_bool(args, "save_board", false);
    let run_linter = opt_bool(args, "run_linter", !sch_paths.is_empty());

    // Pre-read all hierarchical schematics before `save_board: true` mutates `pcb_path` on disk (`PROG-064`).
    let preloaded_sch_texts: Option<Vec<String>> = if run_linter && !sch_paths.is_empty() {
        let loaded = load_hierarchical_sch_texts(&sch_paths, &config.workspace_root)?;
        Some(loaded.into_iter().map(|(_, text, _)| text).collect())
    } else {
        None
    };

    let runner = KicadRunner::discover(KicadRunnerConfig::for_workspace(&config.workspace_root))
        .map_err(|err| ToolDomainError::new("KICAD_UNAVAILABLE", err.to_string()))?;
    let drc_out = runner
        .run_pcb_drc(&pcb_path, save_board)
        .map_err(|err| ToolDomainError::new("KICAD_DRC_ERROR", err.to_string()))?;

    let lint_report = if let Some(sch_texts) = preloaded_sch_texts {
        let pcb_text = read_bounded_utf8_file(&pcb_path, "PCB file")?;
        let refs: Vec<&str> = sch_texts.iter().map(String::as_str).collect();
        let design = DesignIr::from_kicad_sheets(&refs, &pcb_text).map_err(|err| {
            ToolDomainError::new("ECAD_IR_ERROR", format!("failed to parse DesignIr: {err}"))
        })?;
        Some(lint_design(&design, &LintConfig::owo_defaults()))
    } else {
        None
    };

    let refilled_sha256 = drc_out.refilled_board.as_ref().map(|board| {
        let mut hex = String::with_capacity(64);
        for byte in board.pcb_sha256() {
            hex.push_str(&format!("{byte:02x}"));
        }
        hex
    });

    let passed = drc_out.report.is_clean() && lint_report.as_ref().is_none_or(|r| r.passed);

    Ok(json!({
        "passed": passed,
        "save_board": save_board,
        "exit_code": drc_out.exit_code,
        "refilled_pcb_sha256": refilled_sha256,
        "drc_report": to_json_value(&drc_out.report, "drc_report")?,
        "lint_report": lint_report.as_ref().map(|r| to_json_value(r, "lint_report")).transpose()?,
    }))
}

/// Pre-validated render export arguments for `ecad_export`.
struct ValidatedRenderRequest {
    /// Safe single-segment output image filename inside `output_dir`.
    filename: String,
    /// Validated `kicad-cli pcb render` options.
    options: RenderBoardOptions,
}

/// Pre-validated PCBWay CAM arguments for `ecad_export`.
struct ValidatedCamRequest {
    /// Canonical BOM rows.
    bom_rows: Vec<BomRow>,
    /// Locked Black & Gold fabrication notes specification.
    fab_notes: FabNotesSpec,
}

/// Tool 6: `ecad_export` — pre-validates all requested formats before refilling zones and emitting deliverables.
pub(super) fn handle_ecad_export(
    args: &Value,
    config: &ServerConfig,
) -> Result<Value, ToolDomainError> {
    let pcb_path = resolve_clean_path(
        req_str(args, "pcb_path")?,
        &config.workspace_root,
        "pcb_path",
    )?;
    let sch_path = opt_clean_path(args, "sch_path", &config.workspace_root, "sch_path")?;
    let output_dir = resolve_clean_path(
        req_str(args, "output_dir")?,
        &config.workspace_root,
        "output_dir",
    )?;
    let prefix =
        validate_safe_leaf_segment(opt_str(args, "prefix").unwrap_or("owo-board"), "prefix")?;

    let formats: Vec<&str> = args
        .get("formats")
        .and_then(Value::as_array)
        .ok_or_else(|| ToolDomainError::new("INVALID_ARGS", "missing formats array"))?
        .iter()
        .filter_map(Value::as_str)
        .collect();

    // Validate every requested format and payload BEFORE `refill_board_for_export` writes `pcb_path`.
    let mut validated_render: Option<ValidatedRenderRequest> = None;
    let mut validated_cam: Option<ValidatedCamRequest> = None;

    for &fmt in &formats {
        match fmt {
            "gerbers" | "step" | "glb" | "pdfs" | "pos" | "stats" | "ipcd356" => {}
            "bom" => {
                if sch_path.is_none() {
                    return Err(ToolDomainError::new(
                        "INVALID_INPUT",
                        "ecad_export format 'bom' requires 'sch_path'",
                    ));
                }
            }
            "render" => {
                let render_cfg = args.get("render");
                let side = match render_cfg.and_then(|r| opt_str(r, "side")).unwrap_or("top") {
                    "bottom" => RenderSide::Bottom,
                    "left" => RenderSide::Left,
                    "right" => RenderSide::Right,
                    "front" => RenderSide::Front,
                    "back" => RenderSide::Back,
                    _ => RenderSide::Top,
                };
                let quality = match render_cfg
                    .and_then(|r| opt_str(r, "quality"))
                    .unwrap_or("basic")
                {
                    "high" => RenderQuality::High,
                    _ => RenderQuality::Basic,
                };
                let width = match render_cfg {
                    Some(cfg) => opt_u32(cfg, "width", 1600)?,
                    None => 1600,
                };
                let height = match render_cfg {
                    Some(cfg) => opt_u32(cfg, "height", 1200)?,
                    None => 1200,
                };
                let filename = match render_cfg.and_then(|r| opt_str(r, "output_filename")) {
                    Some(raw) => {
                        validate_safe_leaf_segment(raw, "render.output_filename")?.to_owned()
                    }
                    None => format!("{prefix}-render.png"),
                };
                let options = RenderBoardOptions {
                    width,
                    height,
                    side,
                    quality,
                    background: "default".to_owned(),
                    perspective: true,
                    floor: false,
                    zoom: None,
                    rotate: None,
                };
                options
                    .validate()
                    .map_err(|err| ToolDomainError::new("INVALID_ARGS", err.to_string()))?;
                validated_render = Some(ValidatedRenderRequest { filename, options });
            }
            "pcbway_cam" => {
                let bom_rows: Vec<BomRow> =
                    parse_opt_typed(args, "bom_rows")?.ok_or_else(|| {
                        ToolDomainError::new(
                            "INVALID_INPUT",
                            "ecad_export format 'pcbway_cam' requires 'bom_rows'",
                        )
                    })?;
                let fab_notes: FabNotesSpec =
                    parse_opt_typed(args, "fab_notes")?.ok_or_else(|| {
                        ToolDomainError::new(
                            "INVALID_INPUT",
                            "ecad_export format 'pcbway_cam' requires 'fab_notes'",
                        )
                    })?;
                validated_cam = Some(ValidatedCamRequest {
                    bom_rows,
                    fab_notes,
                });
            }
            other => {
                return Err(ToolDomainError::new(
                    "INVALID_ARGS",
                    format!("unsupported export format '{other}'"),
                ));
            }
        }
    }

    let runner = KicadRunner::discover(KicadRunnerConfig::for_workspace(&config.workspace_root))
        .map_err(|err| ToolDomainError::new("KICAD_UNAVAILABLE", err.to_string()))?;
    let refilled = runner
        .refill_board_for_export(&pcb_path)
        .map_err(|err| ToolDomainError::new("KICAD_REFILL_ERROR", err.to_string()))?;

    let mut exported = Map::new();
    for &fmt in &formats {
        match fmt {
            "gerbers" => {
                let out = runner
                    .export_gerbers_and_drill(
                        &refilled,
                        &output_dir.join("gerbers"),
                        &output_dir.join("drills"),
                    )
                    .map_err(|err| ToolDomainError::new("KICAD_EXPORT_ERROR", err.to_string()))?;
                exported.insert("gerbers".to_owned(), to_json_value(&out, "gerbers")?);
            }
            "step" => {
                let path = runner
                    .export_step(&refilled, &output_dir.join(format!("{prefix}.step")))
                    .map_err(|err| ToolDomainError::new("KICAD_EXPORT_ERROR", err.to_string()))?;
                exported.insert("step".to_owned(), json!(path.display().to_string()));
            }
            "glb" => {
                let path = runner
                    .export_glb(&refilled, &output_dir.join(format!("{prefix}.glb")))
                    .map_err(|err| ToolDomainError::new("KICAD_EXPORT_ERROR", err.to_string()))?;
                exported.insert("glb".to_owned(), json!(path.display().to_string()));
            }
            "pdfs" => {
                let out = runner
                    .export_pdfs(&refilled, sch_path.as_deref(), &output_dir, prefix)
                    .map_err(|err| ToolDomainError::new("KICAD_EXPORT_ERROR", err.to_string()))?;
                exported.insert("pdfs".to_owned(), to_json_value(&out, "pdfs")?);
            }
            "bom" => {
                let sch = sch_path.as_deref().ok_or_else(|| {
                    ToolDomainError::new(
                        "INVALID_INPUT",
                        "ecad_export format 'bom' requires 'sch_path'",
                    )
                })?;
                let path = runner
                    .export_bom_raw(
                        sch,
                        &output_dir.join(format!("{prefix}-BOM-raw.csv")),
                        &BomExportOptions::default(),
                    )
                    .map_err(|err| ToolDomainError::new("KICAD_EXPORT_ERROR", err.to_string()))?;
                exported.insert("bom".to_owned(), json!(path.display().to_string()));
            }
            "pos" => {
                let path = runner
                    .export_pos_raw(&refilled, &output_dir.join(format!("{prefix}-POS-raw.csv")))
                    .map_err(|err| ToolDomainError::new("KICAD_EXPORT_ERROR", err.to_string()))?;
                exported.insert("pos".to_owned(), json!(path.display().to_string()));
            }
            "stats" => {
                let stats = runner
                    .export_stats(refilled.pcb_path())
                    .map_err(|err| ToolDomainError::new("KICAD_EXPORT_ERROR", err.to_string()))?;
                exported.insert("stats".to_owned(), stats.raw);
            }
            "ipcd356" => {
                let path = runner
                    .export_ipcd356(
                        refilled.pcb_path(),
                        &output_dir.join(format!("{prefix}.d356")),
                    )
                    .map_err(|err| ToolDomainError::new("KICAD_EXPORT_ERROR", err.to_string()))?;
                exported.insert("ipcd356".to_owned(), json!(path.display().to_string()));
            }
            "render" => {
                if let Some(ref req) = validated_render {
                    let path = runner
                        .render_board(&refilled, &output_dir.join(&req.filename), &req.options)
                        .map_err(|err| {
                            ToolDomainError::new("KICAD_EXPORT_ERROR", err.to_string())
                        })?;
                    exported.insert("render".to_owned(), json!(path.display().to_string()));
                }
            }
            "pcbway_cam" => {
                if let Some(ref cam) = validated_cam {
                    let cam_req = PcbWayCamRequest {
                        prefix: prefix.to_owned(),
                        output_dir: output_dir.clone(),
                        fab_notes: cam.fab_notes.clone(),
                        bom_rows: cam.bom_rows.clone(),
                        sch_path: sch_path.clone(),
                    };
                    let out = runner
                        .export_pcbway_cam(&refilled, &cam_req)
                        .map_err(|err| ToolDomainError::new("KICAD_CAM_ERROR", err.to_string()))?;
                    exported.insert("pcbway_cam".to_owned(), to_json_value(&out, "pcbway_cam")?);
                }
            }
            _ => {}
        }
    }

    Ok(json!({
        "output_dir": output_dir.display().to_string(),
        "drc_clean": refilled.drc_report().is_clean(),
        "exports": Value::Object(exported),
    }))
}

/// Tool 13: `ecad_jobset` — executes a KiCad 10 `.kicad_jobset` pipeline against a `.kicad_pro` project.
pub(super) fn handle_ecad_jobset(
    args: &Value,
    config: &ServerConfig,
) -> Result<Value, ToolDomainError> {
    let mut project_path =
        opt_clean_path(args, "project_path", &config.workspace_root, "project_path")?;
    let mut jobset_path =
        opt_clean_path(args, "jobset_path", &config.workspace_root, "jobset_path")?;

    if let Some(target_name) = opt_str(args, "target") {
        let manifest = load_board_manifest(&config.workspace_root)?;
        let ecad = manifest.ecad_target(target_name)?;
        if project_path.is_none() {
            project_path = Some(resolve_manifest_workspace_path(
                &config.workspace_root,
                &ecad.project,
                "manifest.ecad.project",
            )?);
        }
        if jobset_path.is_none() {
            jobset_path = Some(resolve_manifest_workspace_path(
                &config.workspace_root,
                &ecad.jobset,
                "manifest.ecad.jobset",
            )?);
        }
    }

    let project_path = project_path.ok_or_else(|| {
        ToolDomainError::new(
            "INVALID_INPUT",
            "ecad_jobset requires 'target' or explicit 'project_path' and 'jobset_path'",
        )
    })?;
    let jobset_path = jobset_path.ok_or_else(|| {
        ToolDomainError::new(
            "INVALID_INPUT",
            "ecad_jobset requires 'target' or explicit 'project_path' and 'jobset_path'",
        )
    })?;

    for (path, expected_ext, label) in [
        (&project_path, "kicad_pro", "project_path"),
        (&jobset_path, "kicad_jobset", "jobset_path"),
    ] {
        if let Ok(meta) = fs::symlink_metadata(path)
            && meta.file_type().is_symlink()
        {
            return Err(ToolDomainError::new(
                "SYMLINK_REJECTED",
                format!("{label} `{}` must not be a symlink", path.display()),
            ));
        }
        let ext_ok = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case(expected_ext));
        if !ext_ok {
            return Err(ToolDomainError::new(
                "INVALID_PATH",
                format!(
                    "{label} `{}` must end with `.{expected_ext}`",
                    path.display()
                ),
            ));
        }
    }

    let options = JobsetRunOptions {
        stop_on_error: opt_bool(args, "stop_on_error", false),
        output_name: opt_str(args, "output_name").map(str::to_owned),
    };
    options
        .validate()
        .map_err(|err| ToolDomainError::new("INVALID_ARGS", err.to_string()))?;

    let runner = KicadRunner::discover(KicadRunnerConfig::for_workspace(&config.workspace_root))
        .map_err(|err| ToolDomainError::new("KICAD_UNAVAILABLE", err.to_string()))?;
    let report = runner
        .run_jobset(&project_path, &jobset_path, &options)
        .map_err(|err| ToolDomainError::new("KICAD_JOBSET_ERROR", err.to_string()))?;

    to_json_value(&report, "jobset_run_output")
}

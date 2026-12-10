//! MCAD, Blender, and fabrication packaging MCP tool handlers.

use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use owo_blender_bridge::{
    BlenderBridge, BlenderBridgeConfig, BlenderJobSpec, CadInputSpec, CollisionMatrixSpec,
    DatumCheckSpec, GlbExportSpec, MeshAuditSpec, RenderSpec, StlExportSpec, UsbcPortSweepSpec,
};
use owo_cad_core::connectivity::{evaluate_connectivity_with_base_dir, parse_connectivity_suite};
use owo_cad_core::linter::{LintConfig, lint_design};
use owo_cad_fs::{
    ProcessSpec, StagedTempDir, resolve_staging_root, run_isolated_process, sha256_hex,
};
use owo_fab_pack::{
    BambuBlenderGateSource, BambuBundleRequest, BambuPlateSource, BambuPrintGateThresholds,
    BambuSlicerDiscovery, DEFAULT_SLICER_TIMEOUT, DEFAULT_VALIDATOR_TIMEOUT, EcadPreflightReports,
    McadPackSource, PcbCamSource, PcbPackInput, PcbWayPackRequest, PcbWayScope, ReleaseMode,
    package_bambu_bundle, package_pcbway_release,
};
use owo_kicad_compiler::{BomRow, FabNotesSpec, KicadRunner, KicadRunnerConfig};
use owo_mcad_bridge::{
    BambuBedPreset, BambuPlatePart, BambuPlatePreset, BambuPlateRequest, BrepClashRequest,
    BuildMcadRequest, BuildMcadScriptRequest, InspectStepRequest, McadBridgeConfig, McadTarget,
    StepToGlbRequest, build_mcad, build_mcad_script, check_brep_clash, convert_step_to_glb,
    inspect_step,
};
use serde_json::{Value, json};

use crate::ServerConfig;
use crate::dispatch::ToolDomainError;

use super::ecad::load_design_ir_from_sheets;
use super::{
    opt_bool, opt_clean_path, opt_str, read_bounded_utf8_file, reject_forbidden_temp_root,
    reject_symlinks_in_path, req_str, resolve_clean_path, resolve_path_array, resolve_path_buf,
    to_json_value, validate_safe_leaf_segment,
};

fn parse_mcad_target(raw: &str) -> Result<McadTarget, ToolDomainError> {
    match raw {
        "terminal" => Ok(McadTarget::Terminal),
        "pad" => Ok(McadTarget::Pad),
        other => Err(ToolDomainError::new(
            "INVALID_ARGS",
            format!("unknown MCAD target '{other}'"),
        )),
    }
}

/// Builds an [`McadBridgeConfig`] for `workspace_root` with optional timeout override.
fn build_mcad_config(
    args: &Value,
    config: &ServerConfig,
) -> Result<McadBridgeConfig, ToolDomainError> {
    let mut bridge_cfg = McadBridgeConfig::for_repo_root(&config.workspace_root)
        .map_err(|err| ToolDomainError::new("MCAD_UNAVAILABLE", err.to_string()))?;
    if let Some(secs) = args.get("timeout_secs").and_then(Value::as_u64) {
        bridge_cfg = bridge_cfg.with_timeout(Duration::from_secs(secs));
    }
    Ok(bridge_cfg)
}

/// Tool 7: `mcad_build` — invokes `owo_mcad_bridge::build_mcad` (for built-in targets)
/// or `owo_mcad_bridge::build_mcad_script` (for generic validated workspace `build123d` scripts).
pub(super) fn handle_mcad_build(
    args: &Value,
    config: &ServerConfig,
) -> Result<Value, ToolDomainError> {
    let target_opt = opt_str(args, "target");
    let script_opt = opt_str(args, "script_path");
    let output_dir = resolve_clean_path(
        req_str(args, "output_dir")?,
        &config.workspace_root,
        "output_dir",
    )?;
    reject_symlinks_in_path(&output_dir, &config.workspace_root, "output_dir")?;
    let bridge_cfg = build_mcad_config(args, config)?;

    match (target_opt, script_opt) {
        (Some(target_raw), None) => {
            let target = parse_mcad_target(target_raw)?;
            let offline = opt_bool(args, "offline", false);
            let report = build_mcad(
                &bridge_cfg,
                &BuildMcadRequest {
                    target,
                    output_dir,
                    offline,
                },
            )
            .map_err(|err| ToolDomainError::new("MCAD_BUILD_ERROR", err.to_string()))?;
            to_json_value(&report, "build_mcad_report")
        }
        (None, Some(script_raw)) => {
            let script_path =
                resolve_clean_path(script_raw, &config.workspace_root, "script_path")?;
            reject_symlinks_in_path(&script_path, &config.workspace_root, "script_path")?;
            let ext_ok = script_path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("py"));
            if !ext_ok {
                return Err(ToolDomainError::new(
                    "INVALID_PATH",
                    format!(
                        "script_path `{}` must have `.py` extension",
                        script_path.display()
                    ),
                ));
            }
            let canonical_ws = fs::canonicalize(&config.workspace_root).map_err(|err| {
                ToolDomainError::new(
                    "IO_ERROR",
                    format!(
                        "failed to canonicalize workspace `{}`: {err}",
                        config.workspace_root.display()
                    ),
                )
            })?;
            let canonical_script = fs::canonicalize(&script_path).map_err(|err| {
                ToolDomainError::new(
                    "INVALID_PATH",
                    format!(
                        "script_path `{}` does not exist or cannot be resolved: {err}",
                        script_path.display()
                    ),
                )
            })?;
            if !canonical_script.starts_with(&canonical_ws) {
                return Err(ToolDomainError::new(
                    "PATH_ESCAPE",
                    format!(
                        "script_path `{}` escapes workspace `{}`",
                        script_path.display(),
                        canonical_ws.display()
                    ),
                ));
            }
            if !canonical_script.is_file() {
                return Err(ToolDomainError::new(
                    "INVALID_PATH",
                    format!(
                        "script_path `{}` is not a regular file",
                        script_path.display()
                    ),
                ));
            }

            let script_args: Vec<String> = match args.get("script_args") {
                None => Vec::new(),
                Some(Value::Array(items)) => {
                    let mut out = Vec::with_capacity(items.len());
                    for (idx, item) in items.iter().enumerate() {
                        let s = item.as_str().ok_or_else(|| {
                            ToolDomainError::new(
                                "INVALID_ARGS",
                                format!("script_args[{idx}] must be a string"),
                            )
                        })?;
                        if s.chars().any(char::is_control) {
                            return Err(ToolDomainError::new(
                                "INVALID_ARGS",
                                format!("script_args[{idx}] must not contain control characters"),
                            ));
                        }
                        if s == "--output-dir" || s.starts_with("--output-dir=") {
                            return Err(ToolDomainError::new(
                                "INVALID_ARGS",
                                format!(
                                    "script_args[{idx}] must not override managed --output-dir flag"
                                ),
                            ));
                        }
                        out.push(s.to_owned());
                    }
                    out
                }
                Some(_) => {
                    return Err(ToolDomainError::new(
                        "INVALID_ARGS",
                        "script_args must be an array of strings",
                    ));
                }
            };

            let report = build_mcad_script(
                &bridge_cfg,
                &BuildMcadScriptRequest {
                    script_path: canonical_script,
                    output_dir,
                    script_args,
                },
            )
            .map_err(|err| ToolDomainError::new("MCAD_BUILD_ERROR", err.to_string()))?;
            to_json_value(&report, "build_mcad_script_report")
        }
        (Some(_), Some(_)) => Err(ToolDomainError::new(
            "INVALID_INPUT",
            "mcad_build accepts either 'target' or 'script_path', not both",
        )),
        (None, None) => Err(ToolDomainError::new(
            "INVALID_INPUT",
            "mcad_build requires either 'target' or 'script_path'",
        )),
    }
}

/// Tool 14: `mcad_step_to_glb` — converts a millimeter STEP file to a meter-scaled binary `.glb`.
pub(super) fn handle_mcad_step_to_glb(
    args: &Value,
    config: &ServerConfig,
) -> Result<Value, ToolDomainError> {
    let step_path = resolve_clean_path(
        req_str(args, "step_path")?,
        &config.workspace_root,
        "step_path",
    )?;
    reject_symlinks_in_path(&step_path, &config.workspace_root, "step_path")?;
    let output_glb = resolve_clean_path(
        req_str(args, "output_glb")?,
        &config.workspace_root,
        "output_glb",
    )?;
    reject_symlinks_in_path(&output_glb, &config.workspace_root, "output_glb")?;

    let linear_deflection_mm = args.get("linear_deflection_mm").and_then(Value::as_f64);
    let angular_deflection_rad = args.get("angular_deflection_rad").and_then(Value::as_f64);
    let bridge_cfg = build_mcad_config(args, config)?;

    let report = convert_step_to_glb(
        &bridge_cfg,
        &StepToGlbRequest {
            step_path,
            output_glb,
            linear_deflection_mm,
            angular_deflection_rad,
        },
    )
    .map_err(|err| ToolDomainError::new("MCAD_STEP_TO_GLB_ERROR", err.to_string()))?;

    to_json_value(&report, "step_to_glb_report")
}

/// Environment variable overriding optional FreeCAD binary path.
const ENV_OWO_FREECAD_BIN: &str = "OWO_FREECAD_BIN";
/// Standard macOS FreeCAD headless CLI binary path.
const DEFAULT_MACOS_FREECAD_CMD: &str =
    "/Applications/FreeCAD.app/Contents/Resources/bin/freecadcmd";
/// Standard macOS FreeCAD app binary path.
const DEFAULT_MACOS_FREECAD_BIN: &str = "/Applications/FreeCAD.app/Contents/MacOS/FreeCAD";
/// Default timeout for headless FreeCAD TechDraw export.
const DEFAULT_FREECAD_TIMEOUT: Duration = Duration::from_secs(120);
/// Maximum captured stdout/stderr bytes from FreeCAD (`256 KiB`).
const FREECAD_MAX_OUTPUT_BYTES: usize = 256 * 1024;
/// Maximum size (`64 MiB`) of a TechDraw export file read back into memory for SHA-256 verification.
const FREECAD_MAX_EXPORT_BYTES: u64 = 64 * 1024 * 1024;
/// Deterministic headless-safe FreeCAD Python macro reading its parameters from `OWO_TECHDRAW_SPEC`
/// (zero string interpolation).
const FREECAD_TECHDRAW_MACRO: &str = r#"import json, os, sys
import FreeCAD, Part, TechDraw

spec_path = os.environ["OWO_TECHDRAW_SPEC"]
with open(spec_path, "r", encoding="utf-8") as fh:
    spec = json.load(fh)

doc = FreeCAD.newDocument("OwOTechDraw")
shape = Part.Shape()
shape.read(spec["step_path"])
part_obj = doc.addObject("Part::Feature", "OwOPart")
part_obj.Shape = shape

views = {
    "iso": [("Iso", (1.0, 1.0, 1.0))],
    "front": [("Front", (0.0, -1.0, 0.0))],
    "top": [("Top", (0.0, 0.0, 1.0))],
    "right": [("Right", (1.0, 0.0, 0.0))],
    "three_view": [
        ("Front", (0.0, -1.0, 0.0)),
        ("Top", (0.0, 0.0, 1.0)),
        ("Right", (1.0, 0.0, 0.0)),
    ],
}[spec["projection"]]

fmt = spec["format"]
out_path = spec["output_path"]
scale = float(spec["scale"])

if fmt == "svg" and not getattr(FreeCAD, "GuiUp", False):
    parts = []
    for idx, (_label, direction) in enumerate(views):
        fragment = TechDraw.projectToSVG(shape, FreeCAD.Vector(*direction), "ShowHiddenLines")
        parts.append(f'<g transform="translate({80.0 + idx * 90.0},120.0) scale({scale})">{fragment}</g>')
    svg = (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 420 297">'
        + "".join(parts)
        + "</svg>\n"
    )
    with open(out_path, "w", encoding="utf-8") as fh:
        fh.write(svg)
elif fmt == "dxf":
    page = doc.addObject("TechDraw::DrawPage", "Page")
    for idx, (label, direction) in enumerate(views):
        view = doc.addObject("TechDraw::DrawViewPart", f"View_{label}")
        view.Source = [part_obj]
        view.Direction = FreeCAD.Vector(*direction)
        view.Scale = scale
        view.X = 80.0 + idx * 90.0
        view.Y = 120.0
        page.addView(view)
    doc.recompute()
    TechDraw.writeDXFPage(page, out_path)
else:
    import FreeCADGui, TechDrawGui
    if not getattr(FreeCAD, "GuiUp", False):
        FreeCADGui.setupWithoutGUI()
    page = doc.addObject("TechDraw::DrawPage", "Page")
    template = doc.addObject("TechDraw::DrawSVGTemplate", "Template")
    tpl_path = os.path.join(FreeCAD.getResourceDir(), "Mod", "TechDraw", "Templates", "A4_Landscape_blank.svg")
    if os.path.isfile(tpl_path):
        template.Template = tpl_path
    page.Template = template
    if spec.get("title"):
        page.Label = spec["title"]
    for idx, (label, direction) in enumerate(views):
        view = doc.addObject("TechDraw::DrawViewPart", f"View_{label}")
        view.Source = [part_obj]
        view.Direction = FreeCAD.Vector(*direction)
        view.Scale = scale
        view.X = 80.0 + idx * 90.0
        view.Y = 120.0
        page.addView(view)
    doc.recompute()
    if fmt == "svg":
        TechDrawGui.exportPageAsSvg(page, out_path)
    else:
        TechDrawGui.exportPageAsPdf(page, out_path)
"#;

fn is_executable_regular_file(path: &Path) -> bool {
    fs::metadata(path)
        .map(|meta| meta.is_file() && (meta.permissions().mode() & 0o111) != 0)
        .unwrap_or(false)
}

fn validate_freecad_candidate(candidate: &Path, label: &str) -> Result<PathBuf, ToolDomainError> {
    reject_forbidden_temp_root(candidate, label)?;
    let canonical = fs::canonicalize(candidate).map_err(|err| {
        ToolDomainError::new(
            "FREECAD_UNAVAILABLE",
            format!(
                "{label} at `{}` cannot be resolved: {err}",
                candidate.display()
            ),
        )
    })?;
    reject_forbidden_temp_root(&canonical, label)?;
    if !is_executable_regular_file(&canonical) {
        return Err(ToolDomainError::new(
            "FREECAD_UNAVAILABLE",
            format!(
                "{label} at `{}` is not an executable regular file",
                canonical.display()
            ),
        ));
    }
    Ok(canonical)
}

fn discover_freecad_binary() -> Result<PathBuf, ToolDomainError> {
    let mut searched = Vec::new();
    if let Some(override_val) = std::env::var_os(ENV_OWO_FREECAD_BIN) {
        let trimmed = override_val.to_string_lossy().trim().to_owned();
        if !trimmed.is_empty() {
            let candidate = PathBuf::from(&trimmed);
            if !candidate.is_absolute() {
                return Err(ToolDomainError::new(
                    "FREECAD_UNAVAILABLE",
                    format!(
                        "configured {ENV_OWO_FREECAD_BIN} at `{}` must be an absolute path",
                        candidate.display()
                    ),
                ));
            }
            return validate_freecad_candidate(&candidate, ENV_OWO_FREECAD_BIN);
        }
    }

    for default_bin in [DEFAULT_MACOS_FREECAD_CMD, DEFAULT_MACOS_FREECAD_BIN] {
        let candidate = PathBuf::from(default_bin);
        searched.push(default_bin.to_owned());
        if let Ok(valid) = validate_freecad_candidate(&candidate, "FreeCAD binary") {
            return Ok(valid);
        }
    }

    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            if !dir.is_absolute()
                || dir.starts_with(Path::new("/tmp"))
                || dir.starts_with(Path::new("/private/tmp"))
            {
                continue;
            }
            for name in ["freecadcmd", "freecad"] {
                let candidate = dir.join(name);
                if let Ok(valid) = validate_freecad_candidate(&candidate, "FreeCAD binary") {
                    return Ok(valid);
                }
            }
        }
        searched.push("PATH:freecadcmd|freecad".to_owned());
    }

    Err(ToolDomainError::new(
        "FREECAD_UNAVAILABLE",
        format!(
            "optional FreeCAD not installed (searched: {}); install FreeCAD or set {ENV_OWO_FREECAD_BIN}",
            searched.join(", ")
        ),
    ))
}

/// Tool 15: `freecad_techdraw_export` — exports a 2D TechDraw drawing via optional local FreeCAD.
pub(super) fn handle_freecad_techdraw_export(
    args: &Value,
    config: &ServerConfig,
) -> Result<Value, ToolDomainError> {
    let step_path = resolve_clean_path(
        req_str(args, "step_path")?,
        &config.workspace_root,
        "step_path",
    )?;
    reject_symlinks_in_path(&step_path, &config.workspace_root, "step_path")?;
    let step_ext_ok = step_path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("step") || e.eq_ignore_ascii_case("stp"));
    if !step_ext_ok {
        return Err(ToolDomainError::new(
            "INVALID_PATH",
            format!(
                "step_path `{}` must have `.step` or `.stp` extension",
                step_path.display()
            ),
        ));
    }
    let canonical_step = fs::canonicalize(&step_path).map_err(|err| {
        ToolDomainError::new(
            "INVALID_PATH",
            format!(
                "step_path `{}` does not exist or cannot be resolved: {err}",
                step_path.display()
            ),
        )
    })?;
    if !canonical_step.is_file() {
        return Err(ToolDomainError::new(
            "INVALID_PATH",
            format!("step_path `{}` is not a regular file", step_path.display()),
        ));
    }

    let output_path = resolve_clean_path(
        req_str(args, "output_path")?,
        &config.workspace_root,
        "output_path",
    )?;
    reject_symlinks_in_path(&output_path, &config.workspace_root, "output_path")?;

    let output_ext = output_path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    let format = match opt_str(args, "format") {
        Some(f) => f.to_ascii_lowercase(),
        None => output_ext.clone().unwrap_or_else(|| "pdf".to_owned()),
    };
    if !matches!(format.as_str(), "pdf" | "svg" | "dxf") {
        return Err(ToolDomainError::new(
            "INVALID_ARGS",
            format!("unsupported TechDraw export format '{format}' (expected pdf, svg, or dxf)"),
        ));
    }
    if output_ext.as_deref() != Some(format.as_str()) {
        return Err(ToolDomainError::new(
            "INVALID_PATH",
            format!(
                "output_path `{}` extension must match format `.{format}`",
                output_path.display()
            ),
        ));
    }

    let canonical_output_cmp = output_path
        .parent()
        .and_then(|p| fs::canonicalize(p).ok())
        .and_then(|cp| output_path.file_name().map(|n| cp.join(n)))
        .unwrap_or_else(|| output_path.clone());
    if canonical_output_cmp == canonical_step {
        return Err(ToolDomainError::new(
            "PATH_COLLISION",
            "output_path must differ from step_path",
        ));
    }

    let scale = args.get("scale").and_then(Value::as_f64).unwrap_or(1.0);
    if !scale.is_finite() || scale <= 0.0 {
        return Err(ToolDomainError::new(
            "INVALID_ARGS",
            format!("scale must be finite and > 0.0, got {scale}"),
        ));
    }
    let projection = opt_str(args, "projection").unwrap_or("three_view");
    if !matches!(projection, "iso" | "front" | "top" | "right" | "three_view") {
        return Err(ToolDomainError::new(
            "INVALID_ARGS",
            format!("unsupported projection '{projection}'"),
        ));
    }
    let title = opt_str(args, "title");
    if let Some(t) = title
        && (t.len() > 128 || t.chars().any(char::is_control))
    {
        return Err(ToolDomainError::new(
            "INVALID_ARGS",
            "title must be <= 128 bytes with no control characters",
        ));
    }

    let freecad_bin = discover_freecad_binary()?;

    if let Some(parent) = output_path.parent() {
        fs::create_dir_all(parent).map_err(|err| {
            ToolDomainError::new(
                "IO_ERROR",
                format!(
                    "failed to create output directory `{}`: {err}",
                    parent.display()
                ),
            )
        })?;
    }

    let staging_root = resolve_staging_root(&config.workspace_root).map_err(|err| {
        ToolDomainError::new(
            "STAGING_ERROR",
            format!("failed to resolve staging root: {err}"),
        )
    })?;
    let staged = StagedTempDir::create(&staging_root, "freecad-techdraw-").map_err(|err| {
        ToolDomainError::new(
            "STAGING_ERROR",
            format!("failed to create staged FreeCAD temp dir: {err}"),
        )
    })?;
    let spec_path = staged.path().join("spec.json");
    let macro_path = staged.path().join("techdraw_export.py");
    let spec_json = json!({
        "step_path": canonical_step.display().to_string(),
        "output_path": output_path.display().to_string(),
        "format": format,
        "scale": scale,
        "projection": projection,
        "title": title,
    });
    let spec_bytes = serde_json::to_vec_pretty(&spec_json).map_err(|err| {
        ToolDomainError::new("SERIALIZE_ERROR", format!("failed to encode spec: {err}"))
    })?;
    fs::write(&spec_path, spec_bytes).map_err(|err| {
        ToolDomainError::new("IO_ERROR", format!("failed writing FreeCAD spec: {err}"))
    })?;
    fs::write(&macro_path, FREECAD_TECHDRAW_MACRO).map_err(|err| {
        ToolDomainError::new("IO_ERROR", format!("failed writing FreeCAD macro: {err}"))
    })?;

    let timeout = args
        .get("timeout_secs")
        .and_then(Value::as_u64)
        .map(Duration::from_secs)
        .unwrap_or(DEFAULT_FREECAD_TIMEOUT);
    let mut proc_spec = ProcessSpec::new(&freecad_bin, timeout);
    proc_spec.args = vec![OsString::from(macro_path.as_os_str())];
    proc_spec.working_dir = Some(staged.path().to_path_buf());
    proc_spec.max_stdout_bytes = FREECAD_MAX_OUTPUT_BYTES;
    proc_spec.max_stderr_bytes = FREECAD_MAX_OUTPUT_BYTES;
    proc_spec.env_allowlist.push((
        OsString::from("OWO_TECHDRAW_SPEC"),
        spec_path.into_os_string(),
    ));

    let out = run_isolated_process(&proc_spec)
        .map_err(|err| ToolDomainError::new("FREECAD_EXEC_ERROR", err.to_string()))?;
    if !out.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(ToolDomainError::new(
            "FREECAD_EXEC_ERROR",
            format!(
                "FreeCAD TechDraw export exited with {:?}: {}",
                out.exit_code,
                stderr.trim()
            ),
        ));
    }

    let out_meta = fs::symlink_metadata(&output_path).map_err(|err| {
        ToolDomainError::new(
            "FREECAD_EXPORT_MISSING",
            format!(
                "FreeCAD exited 0 but output `{}` was not created: {err}",
                output_path.display()
            ),
        )
    })?;
    if out_meta.file_type().is_symlink() || !out_meta.is_file() {
        return Err(ToolDomainError::new(
            "SYMLINK_REJECTED",
            format!(
                "FreeCAD output `{}` must be a regular non-symlink file",
                output_path.display()
            ),
        ));
    }
    if out_meta.len() > FREECAD_MAX_EXPORT_BYTES {
        return Err(ToolDomainError::new(
            "FREECAD_EXPORT_TOO_LARGE",
            format!(
                "FreeCAD output `{}` ({} bytes) exceeds {FREECAD_MAX_EXPORT_BYTES}-byte cap",
                output_path.display(),
                out_meta.len()
            ),
        ));
    }
    let exported_bytes = fs::read(&output_path).map_err(|err| {
        ToolDomainError::new(
            "FREECAD_EXPORT_MISSING",
            format!(
                "failed reading FreeCAD output `{}`: {err}",
                output_path.display()
            ),
        )
    })?;
    if exported_bytes.is_empty() {
        return Err(ToolDomainError::new(
            "FREECAD_EXPORT_EMPTY",
            format!(
                "FreeCAD wrote an empty output file at `{}`",
                output_path.display()
            ),
        ));
    }

    Ok(json!({
        "input_step": canonical_step.display().to_string(),
        "output_path": output_path.display().to_string(),
        "format": format,
        "projection": projection,
        "scale": scale,
        "bytes": exported_bytes.len(),
        "sha256": sha256_hex(&exported_bytes),
        "freecad_binary": freecad_bin.display().to_string(),
    }))
}

/// Tool 8: `mcad_inspect` — invokes `inspect_step` and/or pairwise `check_brep_clash`.
pub(super) fn handle_mcad_inspect(
    args: &Value,
    config: &ServerConfig,
) -> Result<Value, ToolDomainError> {
    let step_path = opt_clean_path(args, "step_path", &config.workspace_root, "step_path")?;
    let clash_paths = if args.get("clash_step_paths").is_some() {
        Some(resolve_path_array(
            args,
            "clash_step_paths",
            &config.workspace_root,
            "clash_step_paths",
        )?)
    } else {
        None
    };

    if step_path.is_none() && clash_paths.is_none() {
        return Err(ToolDomainError::new(
            "INVALID_INPUT",
            "mcad_inspect requires 'step_path' and/or 'clash_step_paths'",
        ));
    }

    let bridge_cfg = build_mcad_config(args, config)?;

    let inspect_report = if let Some(path) = step_path {
        let rep = inspect_step(&bridge_cfg, &InspectStepRequest { step_path: path })
            .map_err(|err| ToolDomainError::new("MCAD_INSPECT_ERROR", err.to_string()))?;
        Some(to_json_value(&rep, "step_inspect_report")?)
    } else {
        None
    };

    let clash_report = if let Some(paths) = clash_paths {
        let tolerance_mm3 = args.get("tolerance_mm3").and_then(Value::as_f64);
        let rep = check_brep_clash(
            &bridge_cfg,
            &BrepClashRequest {
                step_paths: paths,
                tolerance_mm3,
            },
        )
        .map_err(|err| ToolDomainError::new("MCAD_CLASH_ERROR", err.to_string()))?;
        Some(to_json_value(&rep, "brep_clash_report")?)
    } else {
        None
    };

    Ok(json!({
        "step_inspect": inspect_report,
        "brep_clash": clash_report,
    }))
}

/// Parses and workspace-resolves `CadInputSpec` entries while unconditionally stripping
/// `step_converter_cmd` so callers can never inject arbitrary subprocess commands (`ADR-0015`).
fn parse_cad_inputs(
    args: &Value,
    field: &str,
    workspace_root: &Path,
) -> Result<Vec<CadInputSpec>, ToolDomainError> {
    let raw = args
        .get(field)
        .ok_or_else(|| ToolDomainError::new("INVALID_ARGS", format!("missing '{field}'")))?;
    let mut inputs: Vec<CadInputSpec> = serde_json::from_value(raw.clone())
        .map_err(|err| ToolDomainError::new("INVALID_ARGS", format!("invalid {field}: {err}")))?;
    for (idx, input) in inputs.iter_mut().enumerate() {
        input.path =
            resolve_path_buf(&input.path, workspace_root, &format!("{field}[{idx}].path"))?;
        input.step_converter_cmd = None;
    }
    Ok(inputs)
}

/// Parses an optional serde-typed field from `args`.
pub(super) fn parse_opt_typed<T: serde::de::DeserializeOwned>(
    args: &Value,
    field: &str,
) -> Result<Option<T>, ToolDomainError> {
    match args.get(field) {
        None => Ok(None),
        Some(val) => serde_json::from_value(val.clone())
            .map(Some)
            .map_err(|err| ToolDomainError::new("INVALID_ARGS", format!("invalid {field}: {err}"))),
    }
}

/// Constructs a discovered [`BlenderBridge`] with optional timeout override.
fn build_blender_bridge(
    args: &Value,
    config: &ServerConfig,
) -> Result<BlenderBridge, ToolDomainError> {
    let mut bridge_cfg = BlenderBridgeConfig::for_workspace(&config.workspace_root);
    if let Some(secs) = args.get("timeout_secs").and_then(Value::as_u64) {
        bridge_cfg.timeout = Duration::from_secs(secs);
    }
    BlenderBridge::discover(bridge_cfg)
        .map_err(|err| ToolDomainError::new("BLENDER_UNAVAILABLE", err.to_string()))
}

/// Tool 9: `blender_verify` — strictly read-only headless Blender 5.2 verification job.
pub(super) fn handle_blender_verify(
    args: &Value,
    config: &ServerConfig,
) -> Result<Value, ToolDomainError> {
    let inputs = parse_cad_inputs(args, "inputs", &config.workspace_root)?;
    let datum_checks: Vec<DatumCheckSpec> =
        parse_opt_typed(args, "datum_checks")?.unwrap_or_default();
    let collision_matrix: Option<CollisionMatrixSpec> = parse_opt_typed(args, "collision_matrix")?;
    let usbc_port_sweeps: Vec<UsbcPortSweepSpec> =
        parse_opt_typed(args, "usbc_port_sweeps")?.unwrap_or_default();
    let mesh_audits: Option<MeshAuditSpec> = parse_opt_typed(args, "mesh_audits")?;

    let spec = BlenderJobSpec {
        inputs,
        datum_checks,
        collision_matrix,
        usbc_port_sweeps,
        mesh_audits,
        renders: Vec::new(),
        glb_export: None,
        stl_exports: Vec::new(),
    };

    let bridge = build_blender_bridge(args, config)?;
    let report = bridge
        .run_job(&spec)
        .map_err(|err| ToolDomainError::new("BLENDER_VERIFY_ERROR", err.to_string()))?;
    to_json_value(&report, "blender_verify_report")
}

/// Tool 10: `blender_render` — headless Blender 5.2 PNG renders, GLB Digital Twin, and STL handoffs.
pub(super) fn handle_blender_render(
    args: &Value,
    config: &ServerConfig,
) -> Result<Value, ToolDomainError> {
    let inputs = parse_cad_inputs(args, "inputs", &config.workspace_root)?;
    let mut renders: Vec<RenderSpec> = parse_opt_typed(args, "renders")?.unwrap_or_default();
    for (idx, render) in renders.iter_mut().enumerate() {
        render.output_path = resolve_path_buf(
            &render.output_path,
            &config.workspace_root,
            &format!("renders[{idx}].output_path"),
        )?;
    }

    let mut glb_export: Option<GlbExportSpec> = parse_opt_typed(args, "glb_export")?;
    if let Some(ref mut glb) = glb_export {
        glb.output_path = resolve_path_buf(
            &glb.output_path,
            &config.workspace_root,
            "glb_export.output_path",
        )?;
        if let Some(ref manifest) = glb.manifest_path {
            glb.manifest_path = Some(resolve_path_buf(
                manifest,
                &config.workspace_root,
                "glb_export.manifest_path",
            )?);
        }
    }

    let mut stl_exports: Vec<StlExportSpec> =
        parse_opt_typed(args, "stl_exports")?.unwrap_or_default();
    for (idx, stl) in stl_exports.iter_mut().enumerate() {
        stl.output_path = resolve_path_buf(
            &stl.output_path,
            &config.workspace_root,
            &format!("stl_exports[{idx}].output_path"),
        )?;
    }

    if renders.is_empty() && glb_export.is_none() && stl_exports.is_empty() {
        return Err(ToolDomainError::new(
            "INVALID_INPUT",
            "blender_render requires at least one of 'renders', 'glb_export', or 'stl_exports'",
        ));
    }

    let datum_checks: Vec<DatumCheckSpec> =
        parse_opt_typed(args, "datum_checks")?.unwrap_or_default();
    let collision_matrix: Option<CollisionMatrixSpec> = parse_opt_typed(args, "collision_matrix")?;
    let usbc_port_sweeps: Vec<UsbcPortSweepSpec> =
        parse_opt_typed(args, "usbc_port_sweeps")?.unwrap_or_default();
    let mesh_audits: Option<MeshAuditSpec> = parse_opt_typed(args, "mesh_audits")?;

    let spec = BlenderJobSpec {
        inputs,
        datum_checks,
        collision_matrix,
        usbc_port_sweeps,
        mesh_audits,
        renders,
        glb_export,
        stl_exports,
    };

    let bridge = build_blender_bridge(args, config)?;
    let report = bridge
        .run_job(&spec)
        .map_err(|err| ToolDomainError::new("BLENDER_RENDER_ERROR", err.to_string()))?;
    to_json_value(&report, "blender_render_report")
}

/// Parses a `release_mode` field (`"prototype"` default or `"production"`).
fn parse_release_mode(args: &Value) -> Result<ReleaseMode, ToolDomainError> {
    match opt_str(args, "release_mode").unwrap_or("prototype") {
        "prototype" => Ok(ReleaseMode::Prototype),
        "production" => Ok(ReleaseMode::Production),
        other => Err(ToolDomainError::new(
            "INVALID_ARGS",
            format!("unknown release_mode '{other}'"),
        )),
    }
}

/// Tool 11: `fab_pack_pcbway` — pre-validates scope/MCAD/ECAD inputs before refilling zones and
/// calling `owo_fab_pack::package_pcbway_release`.
pub(super) fn handle_fab_pack_pcbway(
    args: &Value,
    config: &ServerConfig,
) -> Result<Value, ToolDomainError> {
    let target_name =
        validate_safe_leaf_segment(req_str(args, "target_name")?, "target_name")?.to_owned();
    let revision = validate_safe_leaf_segment(req_str(args, "revision")?, "revision")?.to_owned();
    let output_dir = resolve_clean_path(
        req_str(args, "output_dir")?,
        &config.workspace_root,
        "output_dir",
    )?;
    let scope = match req_str(args, "scope")? {
        "full" => PcbWayScope::Full,
        "pcb_only" => PcbWayScope::PcbOnly,
        "mjf_only" => PcbWayScope::MjfOnly,
        other => {
            return Err(ToolDomainError::new(
                "INVALID_ARGS",
                format!("unknown scope '{other}'"),
            ));
        }
    };
    let release_mode = parse_release_mode(args)?;
    let gates_path = opt_clean_path(args, "gates_path", &config.workspace_root, "gates_path")?;

    // Validate MCAD inputs BEFORE running `refill_board_for_export` so bad MCAD args never mutate `pcb_path`.
    let mcad = if let Some(mcad_val) = args.get("mcad") {
        if let Some(mcad_pcbway_dir) = opt_clean_path(
            mcad_val,
            "prebuilt_mcad_dir",
            &config.workspace_root,
            "mcad.prebuilt_mcad_dir",
        )? {
            let mjf_mesh_paths = resolve_path_array(
                mcad_val,
                "mjf_mesh_paths",
                &config.workspace_root,
                "mcad.mjf_mesh_paths",
            )?;
            Some(McadPackSource::PreBuiltDir {
                mcad_pcbway_dir,
                mjf_mesh_paths,
            })
        } else if let Some(target_raw) = opt_str(mcad_val, "target") {
            let target = parse_mcad_target(target_raw)?;
            let bridge_config = McadBridgeConfig::for_repo_root(&config.workspace_root)
                .map_err(|err| ToolDomainError::new("MCAD_UNAVAILABLE", err.to_string()))?;
            let include_mjf_prototype = opt_bool(mcad_val, "include_mjf_prototype", true);
            Some(McadPackSource::BuildViaBridge {
                target,
                bridge_config: Box::new(bridge_config),
                include_mjf_prototype,
                mjf_3mf_request: None,
            })
        } else {
            return Err(ToolDomainError::new(
                "INVALID_INPUT",
                "fab_pack_pcbway.mcad requires either 'target' or 'prebuilt_mcad_dir'",
            ));
        }
    } else {
        None
    };

    if matches!(scope, PcbWayScope::Full | PcbWayScope::MjfOnly) && mcad.is_none() {
        return Err(ToolDomainError::new(
            "INVALID_INPUT",
            "fab_pack_pcbway requires 'mcad' for 'full' or 'mjf_only' scope",
        ));
    }

    let pcb = if let Some(pcb_val) = args.get("pcb") {
        let prefix =
            validate_safe_leaf_segment(req_str(pcb_val, "prefix")?, "pcb.prefix")?.to_owned();
        let pcb_path = resolve_clean_path(
            req_str(pcb_val, "pcb_path")?,
            &config.workspace_root,
            "pcb.pcb_path",
        )?;
        let sch_path = resolve_clean_path(
            req_str(pcb_val, "sch_path")?,
            &config.workspace_root,
            "pcb.sch_path",
        )?;
        let conn_path = resolve_clean_path(
            req_str(pcb_val, "connectivity_tests_path")?,
            &config.workspace_root,
            "pcb.connectivity_tests_path",
        )?;
        let bom_rows: Vec<BomRow> = parse_opt_typed(pcb_val, "bom_rows")?
            .ok_or_else(|| ToolDomainError::new("INVALID_ARGS", "missing pcb.bom_rows"))?;
        let fab_notes = if let Some(custom) = parse_opt_typed::<FabNotesSpec>(pcb_val, "fab_notes")?
        {
            custom
        } else {
            match opt_str(pcb_val, "board_preset").unwrap_or("terminal_v3") {
                "pad_v1" => FabNotesSpec::owo_pad_v1(&revision),
                _ => FabNotesSpec::owo_terminal_v3(&revision),
            }
        };

        let suite_toml = read_bounded_utf8_file(&conn_path, "pcb.connectivity_tests_path")?;
        let suite = parse_connectivity_suite(&suite_toml)
            .map_err(|err| ToolDomainError::new("CONNECTIVITY_PARSE_ERROR", err.to_string()))?;
        let design = load_design_ir_from_sheets(
            std::slice::from_ref(&sch_path),
            &pcb_path,
            &config.workspace_root,
        )?;
        let netlist = design
            .to_netlist_snapshot()
            .map_err(|err| ToolDomainError::new("ECAD_NETLIST_ERROR", err.to_string()))?;
        let connectivity =
            evaluate_connectivity_with_base_dir(&suite, &netlist, Some(&config.workspace_root))
                .map_err(|err| ToolDomainError::new("CONNECTIVITY_EVAL_ERROR", err.to_string()))?;
        let lint = lint_design(&design, &LintConfig::owo_defaults());

        let runner =
            KicadRunner::discover(KicadRunnerConfig::for_workspace(&config.workspace_root))
                .map_err(|err| ToolDomainError::new("KICAD_UNAVAILABLE", err.to_string()))?;
        let erc = runner
            .run_sch_erc(&sch_path)
            .map_err(|err| ToolDomainError::new("KICAD_ERC_ERROR", err.to_string()))?;
        let refilled_board = runner
            .refill_board_for_export(&pcb_path)
            .map_err(|err| ToolDomainError::new("KICAD_DRC_ERROR", err.to_string()))?;
        let drc = refilled_board.drc_report().clone();

        Some(PcbPackInput {
            prefix,
            fab_notes,
            bom_rows,
            preflight: EcadPreflightReports {
                connectivity,
                erc,
                drc,
                lint,
            },
            cam_source: PcbCamSource::ExportViaKicad {
                runner,
                refilled_board,
                sch_path: Some(sch_path),
            },
        })
    } else {
        None
    };

    let request = PcbWayPackRequest {
        repo_root: config.workspace_root.clone(),
        gates_path,
        release_mode,
        scope,
        target_name,
        revision,
        output_dir,
        pcb,
        mcad,
        validator_python: None,
        validator_script: None,
        validator_timeout: DEFAULT_VALIDATOR_TIMEOUT,
    };

    let report = package_pcbway_release(&request)
        .map_err(|err| ToolDomainError::new("FAB_PACK_PCBWAY_ERROR", err.to_string()))?;
    to_json_value(&report, "pcbway_pack_report")
}

/// Tool 12: `fab_pack_bambu` — executes Blender printability gate, Bambu `.3mf` plate builder,
/// optional BambuStudio slicing, and SHA-256 manifest emission via `owo_fab_pack::package_bambu_bundle`.
pub(super) fn handle_fab_pack_bambu(
    args: &Value,
    config: &ServerConfig,
) -> Result<Value, ToolDomainError> {
    let target_name =
        validate_safe_leaf_segment(req_str(args, "target_name")?, "target_name")?.to_owned();
    let revision = validate_safe_leaf_segment(req_str(args, "revision")?, "revision")?.to_owned();
    let output_dir = resolve_clean_path(
        req_str(args, "output_dir")?,
        &config.workspace_root,
        "output_dir",
    )?;
    let release_mode = parse_release_mode(args)?;
    let gates_path = opt_clean_path(args, "gates_path", &config.workspace_root, "gates_path")?;

    let preset = match opt_str(args, "preset") {
        Some("gate1_coupon_plate") => Some(BambuPlatePreset::Gate1CouponPlate),
        Some(other) => {
            return Err(ToolDomainError::new(
                "INVALID_ARGS",
                format!("unknown Bambu plate preset '{other}'"),
            ));
        }
        None => None,
    };

    let mut parts = Vec::new();
    if let Some(arr) = args.get("parts").and_then(Value::as_array) {
        for (idx, item) in arr.iter().enumerate() {
            let step_path = resolve_clean_path(
                req_str(item, "step_path")?,
                &config.workspace_root,
                &format!("parts[{idx}].step_path"),
            )?;
            let name = req_str(item, "name")?.to_owned();
            let extruder = item
                .get("extruder")
                .and_then(Value::as_u64)
                .and_then(|v| u8::try_from(v).ok())
                .ok_or_else(|| {
                    ToolDomainError::new("INVALID_ARGS", format!("invalid parts[{idx}].extruder"))
                })?;
            parts.push(BambuPlatePart {
                step_path,
                name,
                extruder,
            });
        }
    }

    if preset.is_none() && parts.is_empty() {
        return Err(ToolDomainError::new(
            "INVALID_INPUT",
            "fab_pack_bambu requires either 'preset' or non-empty 'parts'",
        ));
    }

    let bed = match opt_str(args, "bed").unwrap_or("256x256") {
        "180x180" => BambuBedPreset::Bed180x180,
        _ => BambuBedPreset::Bed256x256,
    };
    let margin_mm = args.get("margin_mm").and_then(Value::as_f64);
    let plate_name = opt_str(args, "plate_name").map(str::to_owned);

    let blender_inputs = parse_cad_inputs(args, "blender_inputs", &config.workspace_root)?;
    let mut thresholds = BambuPrintGateThresholds::default();
    if let Some(min_wall) = args.get("min_fdm_wall_mm").and_then(Value::as_f64) {
        thresholds.min_fdm_wall_mm = min_wall;
    }
    if let Some(max_overhang_area) = args.get("max_overhang_area_mm2").and_then(Value::as_f64) {
        thresholds.max_overhang_area_mm2 = Some(max_overhang_area);
    }
    if let Some(req_watertight) = args.get("require_watertight").and_then(Value::as_bool) {
        thresholds.require_watertight = req_watertight;
    }
    let overhang_angle_deg = args.get("overhang_angle_deg").and_then(Value::as_f64);

    let blender_bridge = build_blender_bridge(args, config)?;
    let job_spec = BlenderJobSpec {
        inputs: blender_inputs,
        datum_checks: Vec::new(),
        collision_matrix: Some(CollisionMatrixSpec {
            enabled: true,
            intentional_touch_allowlist: Vec::new(),
        }),
        usbc_port_sweeps: Vec::new(),
        mesh_audits: Some(MeshAuditSpec {
            enabled: true,
            parts: None,
            fdm_min_wall_mm: Some(thresholds.min_fdm_wall_mm),
            cnc_min_wall_mm: None,
            overhang_angle_deg,
            require_watertight: Some(thresholds.require_watertight),
        }),
        renders: Vec::new(),
        glb_export: None,
        stl_exports: Vec::new(),
    };

    let mcad_bridge_cfg = McadBridgeConfig::for_repo_root(&config.workspace_root)
        .map_err(|err| ToolDomainError::new("MCAD_UNAVAILABLE", err.to_string()))?;

    let plate_request = BambuPlateRequest {
        preset,
        parts,
        bed,
        margin_mm,
        plate_name,
        output_3mf: output_dir.join(format!("{target_name}-{revision}.3mf")),
        output_step: Some(output_dir.join(format!("{target_name}-{revision}.step"))),
    };

    let slicer_discovery = if opt_bool(args, "disable_slicer", false) {
        BambuSlicerDiscovery::ForceAbsent
    } else {
        BambuSlicerDiscovery::AutoDetect
    };

    let request = BambuBundleRequest {
        repo_root: config.workspace_root.clone(),
        gates_path,
        release_mode,
        target_name,
        revision,
        output_dir,
        blender_gate: BambuBlenderGateSource::RunViaBridge {
            bridge: blender_bridge,
            job_spec,
        },
        thresholds,
        plate_source: BambuPlateSource::BuildViaBridge {
            bridge_config: mcad_bridge_cfg,
            plate_request,
        },
        slicer_discovery,
        slicer_timeout: DEFAULT_SLICER_TIMEOUT,
    };

    let report = package_bambu_bundle(&request)
        .map_err(|err| ToolDomainError::new("FAB_PACK_BAMBU_ERROR", err.to_string()))?;
    to_json_value(&report, "bambu_bundle_report")
}

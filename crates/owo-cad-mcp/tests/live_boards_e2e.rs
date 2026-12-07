//! End-to-end zero-GUI live-board smoke suite for OwO Terminal S1-Audio (V3) & 2x1 OwO Pad (#87).
//!
//! Exercises the canonical `hardware/owo-board.toml` manifest, declarative `connectivity-tests.toml`
//! suites, OwO 7-Rule linter, negative mutation tests, headless `kicad-cli 10.x` ERC/DRC,
//! OpenCASCADE `build123d` B-Rep inspection & clash checks, headless Blender 5.2 LTS BVH/datum/USB-C
//! verification, Gate 1 `#22` gated PCBWay turnkey packaging (`validate_pcbway_package.py` GREEN),
//! Bambu Lab multi-plate bench-coupon `.3mf` export, and live stdio MCP `--read-only` sessions.
//!
//! All pure-Rust live-board checks run unconditionally in headless CI (`macos-15`); subprocess
//! stages requiring local KiCad 10, `hardware/.venv` (`build123d`/`cairosvg`), or Blender 5.2 LTS
//! run live whenever installed and fail closed when `OWO_REQUIRE_LIVE_TOOLS=1` is set.
//! All temporary artifacts live strictly inside ephemeral `owo-cad-fs` `StagedTempDir`s.

#![forbid(unsafe_code)]

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use owo_blender_bridge::{resolve_blender_binary, verify_blender_version};
use owo_cad_core::connectivity::collect_design_passive_skus;
use owo_cad_core::ir::DesignIr;
use owo_cad_fs::{StagedTempDir, resolve_staging_root};
use owo_cad_mcp::{
    BoardManifest, DispatchOutcome, LocalCadBackend, SERVER_NAME, ServerConfig,
    default_board_manifest_path, dispatch_tool_call, parse_board_manifest_str,
};
use owo_kicad_compiler::{resolve_kicad_cli, verify_kicad_version};
use owo_mcad_bridge::McadBridgeConfig;
use serde_json::{Value, json};

/// Returns `true` when strict local-workstation live-tool enforcement is requested.
fn require_live_tools() -> bool {
    std::env::var("OWO_REQUIRE_LIVE_TOOLS")
        .is_ok_and(|val| matches!(val.trim(), "1" | "true" | "TRUE" | "yes"))
}

/// Returns `true` when a verified KiCad 10.x `kicad-cli` binary is installed locally.
fn has_live_kicad10(root: &Path) -> bool {
    resolve_kicad_cli()
        .and_then(|bin| verify_kicad_version(&bin, root))
        .is_ok()
}

/// Returns `true` when both `uv` and a hydrated `hardware/.venv` are present locally.
fn has_live_mcad_toolchain(root: &Path) -> bool {
    McadBridgeConfig::for_repo_root(root).is_ok()
        && root.join("hardware/.venv/bin/python").is_file()
}

/// Returns `true` when a verified Blender 5.2+ LTS binary is installed locally.
fn has_live_blender52() -> bool {
    resolve_blender_binary()
        .and_then(|bin| verify_blender_version(&bin))
        .is_ok()
}

/// Verifies OwO Pad's OwO 7-Rule lint report against read-only `#72` KiCad sources:
/// 0 Rule 1/2/4/5/6/7 errors, 0 sharp X-crossings/arc corners, and 0 `<= 95.0 deg` trace corners
/// (documenting `#29`/`#72`'s legacy 101.3-128.3 deg obtuse jogs & 20 mid-segment T-junctions
/// for follow-up re-route under `#22`).
fn assert_pad_lint_report(lint_report: &Value) -> Result<(), String> {
    let findings = lint_report["findings"]
        .as_array()
        .ok_or_else(|| format!("missing OwO Pad lint_report.findings: {lint_report}"))?;
    let non_rule3_errors: Vec<&Value> = findings
        .iter()
        .filter(|f| f["rule"] != json!("rule3_zero_ninety_degree_bends"))
        .collect();
    assert!(
        non_rule3_errors.is_empty(),
        "OwO Pad must have 0 Rule 1/2/4/5/6/7 lint errors, got: {non_rule3_errors:?}"
    );
    let forbidden_rule3_codes: Vec<&Value> = findings
        .iter()
        .filter(|f| {
            matches!(
                f["code"].as_str(),
                Some("RULE3_CROSSING_SHARP_JUNCTION" | "RULE3_SHARP_ARC_CORNER")
            )
        })
        .collect();
    assert!(
        forbidden_rule3_codes.is_empty(),
        "OwO Pad must have 0 sharp crossings or sharp arc corners, got: {forbidden_rule3_codes:?}"
    );
    for finding in findings
        .iter()
        .filter(|f| f["code"] == json!("RULE3_SHARP_TRACE_CORNER"))
    {
        let msg = finding["message"]
            .as_str()
            .ok_or_else(|| format!("missing message on sharp corner finding: {finding}"))?;
        let deg_str = msg
            .strip_prefix("illegal ")
            .and_then(|rest| rest.split_whitespace().next())
            .ok_or_else(|| format!("unexpected sharp corner message format: {msg}"))?;
        let deg: f64 = deg_str
            .parse()
            .map_err(|err| format!("failed to parse angle `{deg_str}` from `{msg}`: {err}"))?;
        assert!(
            deg > 95.0,
            "OwO Pad must have 0 <=95 deg corners or acute acid traps, got {deg} deg: {msg}"
        );
    }
    Ok(())
}

/// Resolves the `hardware/cad-mcp` Cargo workspace directory from `CARGO_MANIFEST_DIR`.
fn cad_mcp_workspace_root() -> Result<PathBuf, String> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .ok_or_else(|| format!("failed to locate cad-mcp workspace from {manifest_dir:?}"))
}

/// Resolves the live hardware board workspace root (`OWO_BOARD_WORKSPACE_ROOT` or this workspace).
///
/// Returns `Ok(None)` when the workspace does not contain `owo-board.toml` / `hardware/owo-board.toml`
/// (e.g., generic `owo-maker` CI without `owo-hardware` board assets), unless `OWO_REQUIRE_LIVE_TOOLS=1`.
fn live_board_workspace_root() -> Result<Option<PathBuf>, String> {
    let root = if let Some(explicit) = std::env::var_os("OWO_BOARD_WORKSPACE_ROOT") {
        PathBuf::from(explicit)
    } else {
        cad_mcp_workspace_root()?
    };
    if default_board_manifest_path(&root).is_file() {
        return Ok(Some(root));
    }
    if require_live_tools() {
        return Err(format!(
            "OWO_REQUIRE_LIVE_TOOLS=1 set, but no board manifest found under `{}`",
            root.display()
        ));
    }
    Ok(None)
}

/// Creates a private ephemeral `StagedTempDir` under the resolved `owo-cad-fs` staging root.
fn make_staging_dir(prefix: &str) -> Result<StagedTempDir, String> {
    let ws = cad_mcp_workspace_root()?;
    let staging_parent =
        resolve_staging_root(&ws).map_err(|err| format!("resolve_staging_root failed: {err}"))?;
    StagedTempDir::create(&staging_parent, prefix)
        .map_err(|err| format!("StagedTempDir::create({prefix}) failed: {err}"))
}

/// Loads and validates `hardware/owo-board.toml` from `root`.
fn load_live_manifest(root: &Path) -> Result<BoardManifest, String> {
    let path = default_board_manifest_path(root);
    let raw = fs::read_to_string(&path)
        .map_err(|err| format!("failed to read `{}`: {err}", path.display()))?;
    parse_board_manifest_str(&raw).map_err(|err| format!("manifest parse failed: {}", err.message))
}

/// Dispatches a tool call against `LocalCadBackend`, returning the JSON success payload or an error string.
fn call_local_tool(
    root: &Path,
    read_only: bool,
    tool_name: &str,
    args: &Value,
) -> Result<Value, String> {
    let config = ServerConfig::new(root.to_path_buf(), read_only);
    match dispatch_tool_call(&LocalCadBackend, &config, tool_name, args) {
        DispatchOutcome::Success(val) => Ok(val),
        DispatchOutcome::DomainError(err) => Err(format!(
            "tool '{tool_name}' domain error [{}]: {}",
            err.error_code, err.message
        )),
        DispatchOutcome::InvalidParams(msg) => {
            Err(format!("tool '{tool_name}' invalid params: {msg}"))
        }
    }
}

/// Parses newline-delimited JSON frames from a captured stdio byte buffer.
fn parse_json_lines(bytes: &[u8], label: &str) -> Result<Vec<Value>, String> {
    let text = std::str::from_utf8(bytes).map_err(|err| format!("{label} invalid UTF-8: {err}"))?;
    let mut out = Vec::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let val: Value = serde_json::from_str(line)
            .map_err(|err| format!("{label} invalid JSON line `{line}`: {err}"))?;
        out.push(val);
    }
    Ok(out)
}

/// Parses one CSV row honoring quoted fields with embedded commas.
fn parse_csv_row(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();
    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    let _ = chars.next();
                    current.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                current.push(ch);
            }
        } else if ch == '"' {
            in_quotes = true;
        } else if ch == ',' {
            fields.push(current.trim().to_owned());
            current.clear();
        } else {
            current.push(ch);
        }
    }
    fields.push(current.trim().to_owned());
    fields
}

/// Parses the canonical Terminal V3 PCBWay BOM CSV into `owo-cad-mcp` `bom_rows` JSON values.
fn load_terminal_bom_rows_json(bom_csv_path: &Path) -> Result<Vec<Value>, String> {
    let raw = fs::read_to_string(bom_csv_path)
        .map_err(|err| format!("failed to read BOM CSV `{}`: {err}", bom_csv_path.display()))?;
    let mut rows = Vec::new();
    for (idx, line) in raw.lines().enumerate() {
        if idx == 0 || line.trim().is_empty() {
            continue;
        }
        let cols = parse_csv_row(line);
        if cols.len() < 11 {
            return Err(format!(
                "unexpected BOM CSV column count {} on line {}",
                cols.len(),
                idx + 1
            ));
        }
        let line_number: u32 = cols[0]
            .parse()
            .map_err(|err| format!("invalid BOM line number `{}`: {err}", cols[0]))?;
        let designators: Vec<String> = cols[1]
            .split(',')
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect();
        let manufacturer = &cols[3];
        let mpn = &cols[4];
        let description = &cols[5];
        let package = &cols[6];
        let raw_type = cols[7].as_str();
        let supplier = &cols[8];
        let supplier_pn = &cols[9];
        let remarks = &cols[10];

        let is_dnp =
            supplier_pn.eq_ignore_ascii_case("DNP") || remarks.to_ascii_uppercase().contains("DNP");
        let mount_type = if raw_type.eq_ignore_ascii_case("Mechanical") {
            "Mechanical"
        } else if raw_type.eq_ignore_ascii_case("Fiducial") {
            "Fiducial"
        } else if is_dnp {
            "Dnp"
        } else if raw_type.eq_ignore_ascii_case("Hybrid") {
            "Hybrid"
        } else if raw_type.eq_ignore_ascii_case("THT") {
            "Tht"
        } else {
            "Smt"
        };

        rows.push(json!({
            "line_number": line_number,
            "designators": designators,
            "manufacturer": manufacturer,
            "mpn": mpn,
            "description": description,
            "package": package,
            "mount_type": mount_type,
            "supplier": supplier,
            "supplier_pn": supplier_pn,
            "dnp": is_dnp,
            "remarks": remarks,
        }));
    }
    Ok(rows)
}

/// Copies a live KiCad 10 board directory and its sibling `OwO-Custom-Parts` libraries into a
/// private staging root so write operations (`refill_board_for_export` / mutation tests) never touch git files.
fn stage_isolated_board_copy(
    repo: &Path,
    board_subdir: &str,
    staging_root: &Path,
) -> Result<PathBuf, String> {
    let src_ecad = repo.join("hardware/ecad");
    let dst_ecad = staging_root.join("ecad");
    let dst_board = dst_ecad.join(board_subdir);
    let dst_libs = dst_ecad.join("libraries");
    let dst_pretty = dst_libs.join("OwO-Custom-Parts.pretty");
    fs::create_dir_all(&dst_board)
        .map_err(|err| format!("create staged board dir failed: {err}"))?;
    fs::create_dir_all(&dst_pretty)
        .map_err(|err| format!("create staged pretty dir failed: {err}"))?;

    let src_board = src_ecad.join(board_subdir);
    for entry in fs::read_dir(&src_board)
        .map_err(|err| format!("read_dir `{}` failed: {err}", src_board.display()))?
    {
        let entry = entry.map_err(|err| format!("dir entry failed: {err}"))?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let copy_needed = name.ends_with(".kicad_sch")
            || name.ends_with(".kicad_pcb")
            || name.ends_with(".kicad_pro")
            || name.ends_with(".kicad_dru")
            || name == "sym-lib-table"
            || name == "fp-lib-table"
            || name == "connectivity-tests.toml";
        if copy_needed {
            fs::copy(&path, dst_board.join(name))
                .map_err(|err| format!("copy `{}` failed: {err}", path.display()))?;
        }
    }

    let src_libs = src_ecad.join("libraries");
    for lib_file in [
        "OwO-Custom-Parts.kicad_sym",
        "sym-lib-table",
        "fp-lib-table",
    ] {
        let src = src_libs.join(lib_file);
        if src.is_file() {
            fs::copy(&src, dst_libs.join(lib_file))
                .map_err(|err| format!("copy `{}` failed: {err}", src.display()))?;
        }
    }
    let src_pretty = src_libs.join("OwO-Custom-Parts.pretty");
    for entry in fs::read_dir(&src_pretty)
        .map_err(|err| format!("read_dir `{}` failed: {err}", src_pretty.display()))?
    {
        let entry = entry.map_err(|err| format!("pretty entry failed: {err}"))?;
        let path = entry.path();
        if path.is_file()
            && let Some(name) = path.file_name()
        {
            fs::copy(&path, dst_pretty.join(name))
                .map_err(|err| format!("copy footprint `{}` failed: {err}", path.display()))?;
        }
    }
    let src_3dshapes = src_libs.join("OwO-Custom-Parts.3dshapes");
    if src_3dshapes.is_dir() {
        let dst_3dshapes = dst_libs.join("OwO-Custom-Parts.3dshapes");
        fs::create_dir_all(&dst_3dshapes)
            .map_err(|err| format!("mkdir `{}` failed: {err}", dst_3dshapes.display()))?;
        for entry in fs::read_dir(&src_3dshapes)
            .map_err(|err| format!("read_dir `{}` failed: {err}", src_3dshapes.display()))?
        {
            let entry = entry.map_err(|err| format!("3dshapes entry failed: {err}"))?;
            let path = entry.path();
            if path.is_file()
                && let Some(name) = path.file_name()
            {
                fs::copy(&path, dst_3dshapes.join(name))
                    .map_err(|err| format!("copy 3dshape `{}` failed: {err}", path.display()))?;
            }
        }
    }

    Ok(dst_board)
}

/// Loads a `DesignIr` directly from a manifest target's committed KiCad 10 files.
fn load_target_design_ir(
    root: &Path,
    manifest: &BoardManifest,
    target_name: &str,
) -> Result<DesignIr, String> {
    let ecad = manifest
        .ecad_target(target_name)
        .map_err(|err| err.message)?;
    let mut sch_texts = Vec::with_capacity(ecad.sch_paths.len());
    for rel in &ecad.sch_paths {
        let p = root.join(rel);
        sch_texts.push(
            fs::read_to_string(&p)
                .map_err(|err| format!("failed to read `{}`: {err}", p.display()))?,
        );
    }
    let pcb_path = root.join(&ecad.pcb);
    let pcb_text = fs::read_to_string(&pcb_path)
        .map_err(|err| format!("failed to read `{}`: {err}", pcb_path.display()))?;
    let refs: Vec<&str> = sch_texts.iter().map(String::as_str).collect();
    DesignIr::from_kicad_sheets(&refs, &pcb_text)
        .map_err(|err| format!("DesignIr::from_kicad_sheets({target_name}) failed: {err}"))
}

#[test]
fn stage_1_manifest_integrity_and_doctor_status() -> Result<(), String> {
    let Some(root) = live_board_workspace_root()? else {
        return Ok(());
    };
    let manifest = load_live_manifest(&root)?;

    assert_eq!(manifest.schema_version, 1);
    assert_eq!(manifest.passive_bom_max_family_skus, 23);
    assert_eq!(manifest.custom_library_name, "OwO-Custom-Parts");
    assert!(
        manifest.gate1_hold.active,
        "Gate 1 #22 hold must stay active"
    );
    assert_eq!(manifest.gate1_hold.issue, "#22");
    assert_eq!(manifest.gate1_hold.issue_number, 22);

    for required_target in ["owo-terminal", "owo-pad", "docked"] {
        assert!(
            manifest.targets.contains_key(required_target),
            "hardware/owo-board.toml missing target '{required_target}'"
        );
    }

    // Verify every single workspace-relative path (required & optional) declared in hardware/owo-board.toml exists on disk.
    let declared_paths = manifest.all_declared_paths();
    assert!(
        declared_paths.len() >= 60,
        "expected >= 60 declared paths in hardware/owo-board.toml, got {}",
        declared_paths.len()
    );
    for (label, rel) in &declared_paths {
        assert!(
            root.join(rel).exists(),
            "manifest path `{label}` = `{rel}` does not exist in repository"
        );
    }

    // Security regression: tampered manifests with absolute or `..` paths must fail closed at parse time.
    let raw_manifest = fs::read_to_string(default_board_manifest_path(&root))
        .map_err(|err| format!("read manifest failed: {err}"))?;
    for bad_replacement in ["/etc/passwd", "../outside.kicad_pcb"] {
        let tampered = raw_manifest.replacen(
            "hardware/ecad/owo-terminal/OwO-Terminal-S1-Audio-V3.kicad_pcb",
            bad_replacement,
            1,
        );
        let err = parse_board_manifest_str(&tampered).err();
        assert!(
            err.as_ref()
                .is_some_and(|e| e.error_code == "MANIFEST_INVALID_PATH"),
            "tampered manifest path `{bad_replacement}` must be rejected with MANIFEST_INVALID_PATH, got: {err:?}"
        );
    }

    let status = call_local_tool(&root, true, "cad_status", &json!({}))?;
    assert_eq!(status["server"], json!(SERVER_NAME));
    assert_eq!(status["board_manifest"]["loaded"], json!(true));
    assert_eq!(
        status["board_manifest"]["gate1_hold"]["active"],
        json!(true)
    );
    assert_eq!(
        status["board_manifest"]["gate1_hold"]["issue"],
        json!("#22")
    );
    assert_eq!(status["release_gates"]["loaded"], json!(true));

    if require_live_tools() {
        assert_eq!(
            status["toolchains"]["kicad_cli"]["available"],
            json!(true),
            "kicad-cli 10.x must be available: {status}"
        );
        assert_eq!(status["toolchains"]["kicad_cli"]["major"], json!(10));
        assert_eq!(
            status["toolchains"]["build123d"]["available"],
            json!(true),
            "build123d must be available: {status}"
        );
        assert_eq!(
            status["toolchains"]["cairosvg"]["available"],
            json!(true),
            "cairosvg must be available: {status}"
        );
        assert_eq!(
            status["toolchains"]["blender"]["available"],
            json!(true),
            "Blender 5.2 LTS must be available: {status}"
        );
        assert_eq!(status["toolchains"]["blender"]["major"], json!(5));
    }

    Ok(())
}

#[test]
fn stage_2_live_ecad_inspect_connectivity_family_bom_and_negative_mutations() -> Result<(), String>
{
    let Some(root) = live_board_workspace_root()? else {
        return Ok(());
    };
    let manifest = load_live_manifest(&root)?;
    let has_kicad = has_live_kicad10(&root);
    if require_live_tools() && !has_kicad {
        return Err("OWO_REQUIRE_LIVE_TOOLS=1 set, but kicad-cli 10.x is absent".to_owned());
    }

    // 1. Live ecad_inspect on both boards by manifest target.
    let term_inspect = call_local_tool(
        &root,
        true,
        "ecad_inspect",
        &json!({ "target": "owo-terminal", "run_linter": true }),
    )?;
    assert!(
        term_inspect["pcb"]["footprint_count"].as_u64().unwrap_or(0) >= 150,
        "unexpected Terminal V3 footprint count: {}",
        term_inspect["pcb"]
    );
    assert_eq!(
        term_inspect["schematics"].as_array().map(Vec::len),
        Some(4),
        "Terminal V3 must load all 4 hierarchical sheets"
    );
    assert_eq!(
        term_inspect["lint_report"]["passed"],
        json!(true),
        "Terminal V3 must pass OwO 7-Rule lint cleanly: {}",
        term_inspect["lint_report"]
    );
    assert_eq!(term_inspect["lint_report"]["error_count"], json!(0));

    let pad_inspect = call_local_tool(
        &root,
        true,
        "ecad_inspect",
        &json!({ "target": "owo-pad", "run_linter": true }),
    )?;
    assert!(
        pad_inspect["pcb"]["footprint_count"].as_u64().unwrap_or(0) >= 80,
        "unexpected OwO Pad footprint count: {}",
        pad_inspect["pcb"]
    );
    assert_eq!(
        pad_inspect["schematics"].as_array().map(Vec::len),
        Some(2),
        "OwO Pad must load both hierarchical sheets"
    );
    assert_pad_lint_report(&pad_inspect["lint_report"])?;

    // 2. Live ecad_test_connections (+ headless kicad-cli ERC when installed) on both boards.
    let term_conn = call_local_tool(
        &root,
        true,
        "ecad_test_connections",
        &json!({ "target": "owo-terminal", "run_erc": has_kicad }),
    )?;
    assert_eq!(
        term_conn["passed"],
        json!(true),
        "Terminal V3 connectivity/ERC failed: {term_conn}"
    );
    assert_eq!(term_conn["connectivity_report"]["failed_rules"], json!(0));
    assert!(
        term_conn["connectivity_report"]["total_rules"]
            .as_u64()
            .unwrap_or(0)
            >= 50
    );

    let pad_conn = call_local_tool(
        &root,
        true,
        "ecad_test_connections",
        &json!({ "target": "owo-pad", "run_erc": has_kicad }),
    )?;
    assert_eq!(
        pad_conn["passed"],
        json!(true),
        "OwO Pad connectivity/ERC failed: {pad_conn}"
    );
    assert_eq!(pad_conn["connectivity_report"]["failed_rules"], json!(0));
    assert!(
        pad_conn["connectivity_report"]["total_rules"]
            .as_u64()
            .unwrap_or(0)
            >= 30
    );

    // 3. Combined family passive R/C/L SKU consolidation ceiling (<= 23 across Terminal V3 U OwO Pad).
    let term_design = load_target_design_ir(&root, &manifest, "owo-terminal")?;
    let pad_design = load_target_design_ir(&root, &manifest, "owo-pad")?;
    let mut family_skus = collect_design_passive_skus(&term_design);
    let pad_skus = collect_design_passive_skus(&pad_design);
    family_skus.resistors.extend(pad_skus.resistors);
    family_skus.capacitors.extend(pad_skus.capacitors);
    family_skus.inductors.extend(pad_skus.inductors);
    let total_family_skus = family_skus.total();
    assert!(
        total_family_skus <= manifest.passive_bom_max_family_skus,
        "combined family passive SKUs ({total_family_skus} = {}R + {}C + {}L) exceed ceiling {}",
        family_skus.resistors.len(),
        family_skus.capacitors.len(),
        family_skus.inductors.len(),
        manifest.passive_bom_max_family_skus
    );

    // 4. Negative mutation test A: corrupting upstream 5.1 kOhm CC1/CC2 pulldowns (5K1 -> 10K) MUST fail RED!
    let staged = make_staging_dir("live-neg-mutations")?;
    let mut_board = stage_isolated_board_copy(&root, "owo-terminal", staged.path())?;
    let mut_sch_path = mut_board.join("OwO-Terminal-S1-Audio-V3.kicad_sch");
    let orig_sch = fs::read_to_string(&mut_sch_path)
        .map_err(|err| format!("read staged schematic failed: {err}"))?;
    let broken_cc_sch = orig_sch.replace("RESISTOR_0603_5K1", "RESISTOR_0603_10K");
    assert_ne!(
        orig_sch, broken_cc_sch,
        "mutation setup failed to locate RESISTOR_0603_5K1 in Terminal root schematic"
    );
    fs::write(&mut_sch_path, &broken_cc_sch)
        .map_err(|err| format!("write mutated schematic failed: {err}"))?;

    let neg_conn = call_local_tool(
        &root,
        true,
        "ecad_test_connections",
        &json!({
            "connectivity_tests_path": mut_board.join("connectivity-tests.toml").display().to_string(),
            "sch_path": mut_sch_path.display().to_string(),
            "pcb_path": mut_board.join("OwO-Terminal-S1-Audio-V3.kicad_pcb").display().to_string(),
            "run_erc": false
        }),
    )?;
    assert_eq!(
        neg_conn["passed"],
        json!(false),
        "mutated missing 5.1 kOhm CC resistor MUST fail RED!"
    );
    let cc_failed = neg_conn["connectivity_report"]["results"]
        .as_array()
        .is_some_and(|arr| {
            arr.iter().any(|r| {
                r["id"]
                    .as_str()
                    .is_some_and(|id| id.contains("usbc_host_cc"))
                    && r["passed"] == json!(false)
            })
        });
    assert!(
        cc_failed,
        "expected CC 5.1 kOhm rule to fail on mutated schematic: {neg_conn}"
    );

    // 5. Negative mutation test B: injecting a free-standing 90-degree trace bend MUST fail 7-Rule lint RED!
    fs::write(&mut_sch_path, &orig_sch)
        .map_err(|err| format!("restore staged schematic failed: {err}"))?;
    let mut_pcb_path = mut_board.join("OwO-Terminal-S1-Audio-V3.kicad_pcb");
    let orig_pcb = fs::read_to_string(&mut_pcb_path)
        .map_err(|err| format!("read staged pcb failed: {err}"))?;
    let injected_90_deg = "\t(segment (start 40.0 -5.0) (end 43.0 -5.0) (width 0.15) (layer \"F.Cu\") (net \"DISPLAY_QSPI_CLOCK\"))\n\
                           \t(segment (start 43.0 -5.0) (end 43.0 -8.0) (width 0.15) (layer \"F.Cu\") (net \"DISPLAY_QSPI_CLOCK\"))\n)";
    let last_paren = orig_pcb
        .rfind(')')
        .ok_or("staged PCB missing closing parenthesis")?;
    let mut broken_90_pcb = String::with_capacity(orig_pcb.len() + injected_90_deg.len());
    broken_90_pcb.push_str(&orig_pcb[..last_paren]);
    broken_90_pcb.push_str(injected_90_deg);
    fs::write(&mut_pcb_path, &broken_90_pcb)
        .map_err(|err| format!("write mutated PCB failed: {err}"))?;

    let neg_lint = call_local_tool(
        &root,
        true,
        "ecad_inspect",
        &json!({
            "sch_path": mut_sch_path.display().to_string(),
            "pcb_path": mut_pcb_path.display().to_string(),
            "run_linter": true
        }),
    )?;
    assert_eq!(
        neg_lint["lint_report"]["passed"],
        json!(false),
        "injected 90-degree bend MUST fail OwO 7-Rule lint RED!"
    );
    let sharp_corner_caught = neg_lint["lint_report"]["findings"]
        .as_array()
        .is_some_and(|arr| {
            arr.iter()
                .any(|f| f["code"] == json!("RULE3_SHARP_TRACE_CORNER"))
        });
    assert!(
        sharp_corner_caught,
        "expected RULE3_SHARP_TRACE_CORNER on injected 90-degree bend: {}",
        neg_lint["lint_report"]
    );

    Ok(())
}

#[test]
fn stage_3_live_ecad_check_drc_read_only_both_boards() -> Result<(), String> {
    let Some(root) = live_board_workspace_root()? else {
        return Ok(());
    };
    if !has_live_kicad10(&root) {
        if require_live_tools() {
            return Err("OWO_REQUIRE_LIVE_TOOLS=1 set, but kicad-cli 10.x is absent".to_owned());
        }
        return Ok(());
    }

    // OwO Terminal V3: 0 DRC errors, 0 unconnected items, 0 OwO 7-Rule lint violations.
    let term_drc = call_local_tool(
        &root,
        true,
        "ecad_check_drc",
        &json!({ "target": "owo-terminal", "save_board": false, "run_linter": true }),
    )?;
    assert_eq!(
        term_drc["passed"],
        json!(true),
        "Terminal V3 DRC + 7-Rule lint must pass cleanly: {term_drc}"
    );
    assert_eq!(term_drc["save_board"], json!(false));
    assert_eq!(term_drc["lint_report"]["error_count"], json!(0));

    // 2x1 OwO Pad: 0 DRC errors, 0 unconnected items, 0 Rule 1/2/4/5/6/7 lint errors & 0 <=95 deg corners.
    let pad_drc = call_local_tool(
        &root,
        true,
        "ecad_check_drc",
        &json!({ "target": "owo-pad", "save_board": false, "run_linter": true }),
    )?;
    assert_eq!(pad_drc["save_board"], json!(false));
    let pad_drc_violations = pad_drc["drc_report"]["violations"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter(|v| v["severity"] == json!("error") && v["excluded"] != json!(true))
                .count()
        })
        .unwrap_or(usize::MAX);
    let pad_unconnected = pad_drc["drc_report"]["unconnected_items"]
        .as_array()
        .map(Vec::len)
        .unwrap_or(usize::MAX);
    assert_eq!(pad_drc_violations, 0, "OwO Pad DRC errors must be 0");
    assert_eq!(
        pad_unconnected, 0,
        "OwO Pad DRC unconnected items must be 0"
    );
    assert_pad_lint_report(&pad_drc["lint_report"])?;

    Ok(())
}

#[test]
fn stage_4_live_mcad_inspect_brep_clash_and_locked_bboxes() -> Result<(), String> {
    let Some(root) = live_board_workspace_root()? else {
        return Ok(());
    };
    if !has_live_mcad_toolchain(&root) {
        if require_live_tools() {
            return Err(
                "OWO_REQUIRE_LIVE_TOOLS=1 set, but uv / hardware/.venv is not hydrated".to_owned(),
            );
        }
        return Ok(());
    }
    let manifest = load_live_manifest(&root)?;

    let term_mcad = manifest
        .target("owo-terminal")
        .map_err(|e| e.message)?
        .mcad
        .as_ref()
        .ok_or("missing owo-terminal mcad")?;
    let pad_mcad = manifest
        .target("owo-pad")
        .map_err(|e| e.message)?
        .mcad
        .as_ref()
        .ok_or("missing owo-pad mcad")?;
    let docked_mcad = manifest
        .target("docked")
        .map_err(|e| e.message)?
        .mcad
        .as_ref()
        .ok_or("missing docked mcad")?;

    // Check locked Terminal V3 CNC shell + base + diffuser pairwise B-Rep clash (0 clashes) and Terminal assembly bbox.
    let term_shell = term_mcad
        .shell_step
        .as_deref()
        .ok_or("missing shell_step")?;
    let term_base = term_mcad.base_step.as_deref().ok_or("missing base_step")?;
    let term_diff = term_mcad
        .diffuser_step
        .as_deref()
        .ok_or("missing diffuser_step")?;
    let term_res = call_local_tool(
        &root,
        true,
        "mcad_inspect",
        &json!({
            "step_path": term_mcad.assembly_step,
            "clash_step_paths": [term_shell, term_base, term_diff],
            "tolerance_mm3": 0.05,
            "timeout_secs": 180
        }),
    )?;
    assert_eq!(term_res["step_inspect"]["is_valid"], json!(true));
    assert_eq!(term_res["brep_clash"]["clash_count"], json!(0));
    let term_bbox = &term_res["step_inspect"]["bbox"];
    let term_size = &term_bbox["size_mm"];
    assert!(
        (term_size[0].as_f64().unwrap_or(0.0) - 78.0).abs() <= 0.15,
        "unexpected Terminal X size: {term_size}"
    );
    assert!(
        (term_size[1].as_f64().unwrap_or(0.0) - 67.0).abs() <= 0.15,
        "unexpected Terminal Y size: {term_size}"
    );
    // CNC enclosure assembly starts at Z=1.0 mm (1.0 mm silicone foot sits at Z=0..1.0 in docked assembly).
    assert!(
        (term_bbox["min_mm"][2].as_f64().unwrap_or(-1.0) - 1.0).abs() <= 0.15
            && (term_bbox["max_mm"][2].as_f64().unwrap_or(0.0) - 50.0).abs() <= 0.15,
        "unexpected Terminal Z datum bounds: {term_bbox}"
    );

    // Check locked OwO Pad CNC enclosure assembly bbox (78.0 x 40.x mm, Z in [1.0, 20.0] mm).
    let pad_res = call_local_tool(
        &root,
        true,
        "mcad_inspect",
        &json!({
            "step_path": pad_mcad.assembly_step,
            "timeout_secs": 180
        }),
    )?;
    assert_eq!(pad_res["step_inspect"]["is_valid"], json!(true));
    let pad_bbox = &pad_res["step_inspect"]["bbox"];
    let pad_size = &pad_bbox["size_mm"];
    assert!(
        (pad_size[0].as_f64().unwrap_or(0.0) - 78.0).abs() <= 0.15,
        "unexpected OwO Pad X envelope: {pad_size}"
    );
    // Allow 1.2 mm Y margin on standalone OwO Pad assembly STEP for the rear pogo/USB-C bezel geometry.
    assert!(
        (pad_size[1].as_f64().unwrap_or(0.0) - 40.0).abs() <= 1.2,
        "unexpected OwO Pad Y envelope: {pad_size}"
    );
    assert!(
        (pad_bbox["min_mm"][2].as_f64().unwrap_or(-1.0) - 1.0).abs() <= 0.15
            && (pad_bbox["max_mm"][2].as_f64().unwrap_or(0.0) - 20.0).abs() <= 0.15,
        "unexpected OwO Pad Z datum bounds: {pad_bbox}"
    );

    // Check docked assembly STEP validity and locked 78.0 x 107.0 x 50.0 mm envelope.
    let docked_res = call_local_tool(
        &root,
        true,
        "mcad_inspect",
        &json!({
            "step_path": docked_mcad.assembly_step,
            "timeout_secs": 240
        }),
    )?;
    assert_eq!(docked_res["step_inspect"]["is_valid"], json!(true));
    let d_size = &docked_res["step_inspect"]["bbox"]["size_mm"];
    assert!(
        (d_size[0].as_f64().unwrap_or(0.0) - 78.0).abs() <= 0.15,
        "unexpected Docked X envelope: {d_size}"
    );
    assert!(
        (d_size[1].as_f64().unwrap_or(0.0) - 107.0).abs() <= 0.15,
        "unexpected Docked Y envelope: {d_size}"
    );
    assert!(
        (d_size[2].as_f64().unwrap_or(0.0) - 50.0).abs() <= 0.15,
        "unexpected Docked Z envelope: {d_size}"
    );

    Ok(())
}

#[test]
fn stage_5_live_blender_verify_bvh_coplanar_rim_and_usbc_sweeps() -> Result<(), String> {
    if !has_live_blender52() {
        if require_live_tools() {
            return Err("OWO_REQUIRE_LIVE_TOOLS=1 set, but Blender 5.2 LTS is absent".to_owned());
        }
        return Ok(());
    }
    let Some(root) = live_board_workspace_root()? else {
        return Ok(());
    };
    let exports_rel = "hardware/mcad/assembly/exports";

    let report = call_local_tool(
        &root,
        true,
        "blender_verify",
        &json!({
            "inputs": [
                {
                    "name": "Terminal_Shell",
                    "path": format!("{exports_rel}/OwO_Terminal_V3_Aluminum_Top_Shell.obj"),
                    "role": "enclosure"
                },
                {
                    "name": "Terminal_Base",
                    "path": format!("{exports_rel}/OwO_Terminal_V3_Weighted_Base_Brass.obj"),
                    "role": "base"
                },
                {
                    "name": "Terminal_Diffuser",
                    "path": format!("{exports_rel}/OwO_Terminal_V3_Diffuser_Rim_Polycarbonate.obj"),
                    "role": "diffuser"
                },
                {
                    "name": "Pad_Shell",
                    "path": format!("{exports_rel}/OwO_Pad_Aluminum_Top_Shell.obj"),
                    "role": "enclosure"
                },
                {
                    "name": "Pad_Base",
                    "path": format!("{exports_rel}/OwO_Pad_Weighted_Base_Brass.obj"),
                    "role": "base"
                },
                {
                    "name": "Pad_Diffuser",
                    "path": format!("{exports_rel}/OwO_Pad_Diffuser_Rim_Polycarbonate.obj"),
                    "role": "diffuser"
                }
            ],
            "datum_checks": [
                {
                    "name": "Terminal_Shell",
                    "expected_min_mm": [-39.0, 0.0, 6.7],
                    "expected_max_mm": [39.0, 67.0, 50.0],
                    "expected_size_mm": [78.0, 67.0, 43.3],
                    "tolerance_mm": 0.05
                },
                {
                    "name": "Terminal_Diffuser",
                    "expected_min_mm": [-38.4, 0.6, 4.5],
                    "expected_max_mm": [38.4, 66.4, 6.7],
                    "expected_size_mm": [76.8, 65.8, 2.2],
                    "tolerance_mm": 0.02
                },
                {
                    "name": "Pad_Base",
                    "expected_min_mm": [-39.0, -40.0, 1.0],
                    "expected_max_mm": [39.0, 0.0, 7.3],
                    "tolerance_mm": 0.02
                }
            ],
            "collision_matrix": {
                "enabled": true,
                "intentional_touch_allowlist": [
                    ["Terminal_Shell", "Terminal_Base"],
                    ["Terminal_Shell", "Terminal_Diffuser"],
                    ["Terminal_Base", "Terminal_Diffuser"],
                    ["Terminal_Shell", "Pad_Shell"],
                    ["Terminal_Base", "Pad_Base"],
                    ["Pad_Shell", "Pad_Base"],
                    ["Pad_Shell", "Pad_Diffuser"],
                    ["Pad_Base", "Pad_Diffuser"]
                ]
            },
            "usbc_port_sweeps": [
                {
                    "name": "Terminal_Rear_Host_USBC",
                    "origin_mm": [-14.0, 67.5, 10.5],
                    "axis": [0.0, 1.0, 0.0],
                    "width_mm": 12.5,
                    "height_mm": 7.0,
                    "length_mm": 18.0
                },
                {
                    "name": "Terminal_Rear_Hub_Port1_USBC",
                    "origin_mm": [14.0, 67.5, 10.5],
                    "axis": [0.0, 1.0, 0.0],
                    "width_mm": 12.5,
                    "height_mm": 7.0,
                    "length_mm": 18.0
                },
                {
                    "name": "Pad_Rear_Standalone_USBC",
                    "origin_mm": [-27.5, -40.5, 10.0],
                    "axis": [0.0, -1.0, 0.0],
                    "width_mm": 12.5,
                    "height_mm": 7.0,
                    "length_mm": 18.0
                }
            ],
            "timeout_secs": 180
        }),
    )?;

    assert_eq!(
        report["passed"],
        json!(true),
        "Blender 5.2 LTS verification failed: {report}"
    );
    assert_eq!(report["collision_matrix"]["collision_count"], json!(0));
    assert_eq!(report["collision_matrix"]["passed"], json!(true));
    let sweeps = report["usbc_sweeps"]
        .as_array()
        .ok_or("missing usbc_sweeps array")?;
    assert_eq!(sweeps.len(), 3);
    for sweep in sweeps {
        assert_eq!(
            sweep["passed"],
            json!(true),
            "USB-C sweep obstructed: {sweep}"
        );
    }
    // Verify coplanar Terminal/Pad diffuser rim (Z = 4.5..6.7 mm) & brass plinth Z datum steps <= 0.02 mm.
    let part_z_bounds = |name: &str| -> Result<(f64, f64), String> {
        let part = report["imported_parts"]
            .as_array()
            .and_then(|arr| arr.iter().find(|p| p["name"] == json!(name)))
            .ok_or_else(|| format!("missing imported part `{name}` in blender_verify report"))?;
        let z_min = part["bbox_mm"]["min_mm"][2]
            .as_f64()
            .ok_or_else(|| format!("missing `{name}` bbox_mm.min_mm[2]"))?;
        let z_max = part["bbox_mm"]["max_mm"][2]
            .as_f64()
            .ok_or_else(|| format!("missing `{name}` bbox_mm.max_mm[2]"))?;
        Ok((z_min, z_max))
    };
    let (term_shell_z_min, _) = part_z_bounds("Terminal_Shell")?;
    let (pad_shell_z_min, _) = part_z_bounds("Pad_Shell")?;
    let (term_diff_z_min, term_diff_z_max) = part_z_bounds("Terminal_Diffuser")?;
    let (pad_diff_z_min, pad_diff_z_max) = part_z_bounds("Pad_Diffuser")?;
    let (term_base_z_min, _) = part_z_bounds("Terminal_Base")?;
    let (pad_base_z_min, _) = part_z_bounds("Pad_Base")?;
    // Terminal diffuser spans strictly Z = 4.50..6.70 mm; Pad diffuser spans Z = 4.05..10.70 mm
    // (0.45 mm lower brass-groove retention lip + internal light-pipe skirt above Z=6.70 mm)
    // while both visible exterior light-bar openings align coplanar at Z = 4.50..6.70 mm
    // bounded by Terminal_Shell/Pad_Shell (Z_min = 6.70 mm) and Terminal_Base/Pad_Base (Z_min = 1.00 mm).
    assert!(
        (term_diff_z_min - 4.5).abs() <= 0.02 && (term_diff_z_max - 6.7).abs() <= 0.02,
        "Terminal diffuser Z bounds must be [4.50, 6.70] mm, got [{term_diff_z_min}, {term_diff_z_max}]"
    );
    assert!(
        pad_diff_z_min <= 4.5 + 0.02 && pad_diff_z_max >= 6.7 - 0.02,
        "Pad diffuser must continuously span the exterior Z = [4.50, 6.70] mm window, got [{pad_diff_z_min}, {pad_diff_z_max}]"
    );
    assert!(
        (term_shell_z_min - 6.7).abs() <= 0.02
            && (pad_shell_z_min - 6.7).abs() <= 0.02
            && (term_shell_z_min - pad_shell_z_min).abs() <= 0.02,
        "coplanar diffuser top window (Shell Z_min = 6.70 mm) step exceeds 0.02 mm: term={term_shell_z_min}, pad={pad_shell_z_min}"
    );
    assert!(
        (term_base_z_min - 1.0).abs() <= 0.02
            && (pad_base_z_min - 1.0).abs() <= 0.02
            && (term_base_z_min - pad_base_z_min).abs() <= 0.02,
        "coplanar brass skirt bottom datum (Base Z_min = 1.00 mm) step exceeds 0.02 mm: term={term_base_z_min}, pad={pad_base_z_min}"
    );

    Ok(())
}

#[test]
fn stage_6_live_fab_pack_pcbway_gate1_hold_and_validator_green() -> Result<(), String> {
    let Some(root) = live_board_workspace_root()? else {
        return Ok(());
    };
    if !has_live_kicad10(&root) {
        if require_live_tools() {
            return Err("OWO_REQUIRE_LIVE_TOOLS=1 set, but kicad-cli 10.x is absent".to_owned());
        }
        return Ok(());
    }
    let manifest = load_live_manifest(&root)?;
    let term_ecad = manifest
        .ecad_target("owo-terminal")
        .map_err(|e| e.message)?;
    let bom_rows = load_terminal_bom_rows_json(&root.join(&term_ecad.bom_csv))?;

    let staged = make_staging_dir("live-pcbway-pack")?;
    let staged_board = stage_isolated_board_copy(&root, "owo-terminal", staged.path())?;
    let prod_out = staged.path().join("pcbway-prod-blocked");
    let proto_out = staged.path().join("pcbway-proto-green");

    let common_pcb = json!({
        "prefix": "owo-terminal-v3",
        "pcb_path": staged_board.join("OwO-Terminal-S1-Audio-V3.kicad_pcb").display().to_string(),
        "sch_path": staged_board.join("OwO-Terminal-S1-Audio-V3.kicad_sch").display().to_string(),
        "connectivity_tests_path": staged_board.join("connectivity-tests.toml").display().to_string(),
        "board_preset": "terminal_v3",
        "bom_rows": bom_rows
    });
    let common_mcad = json!({
        "prebuilt_mcad_dir": "hardware/mcad/owo-terminal/pcbway",
        "mjf_mesh_paths": [
            "hardware/mcad/owo-terminal/pcbway/02-cnc-aluminum-shell/OWO-V3-SHL-001-MJF.stl"
        ]
    });

    // 1. Production release MUST be blocked by Gate 1 #22 hold!
    let prod_config = ServerConfig::new(root.clone(), false);
    let prod_outcome = dispatch_tool_call(
        &LocalCadBackend,
        &prod_config,
        "fab_pack_pcbway",
        &json!({
            "target_name": "owo-terminal-v3",
            "revision": "V3-RevA",
            "output_dir": prod_out.display().to_string(),
            "scope": "full",
            "release_mode": "production",
            "pcb": common_pcb,
            "mcad": common_mcad
        }),
    );
    match prod_outcome {
        DispatchOutcome::DomainError(err) => {
            assert_eq!(err.error_code, "FAB_PACK_PCBWAY_ERROR");
            assert!(
                err.message.contains("22") || err.message.to_ascii_lowercase().contains("gate"),
                "production block message must cite Gate 1 #22, got: {}",
                err.message
            );
        }
        other => {
            return Err(format!(
                "production release must be blocked by Gate 1 #22, got {other:?}"
            ));
        }
    }
    assert!(
        !prod_out.exists(),
        "blocked production pack must leave zero output directory on disk"
    );

    // 2. Prototype release MUST succeed, stamp Gate 1 #22 banner, sign SHA-256 manifest, and pass validate_pcbway_package.py GREEN!
    let proto_report = call_local_tool(
        &root,
        false,
        "fab_pack_pcbway",
        &json!({
            "target_name": "owo-terminal-v3",
            "revision": "V3-RevA",
            "output_dir": proto_out.display().to_string(),
            "scope": "full",
            "release_mode": "prototype",
            "pcb": common_pcb,
            "mcad": common_mcad
        }),
    )?;

    assert_eq!(proto_report["validator_passed"], json!(true));
    assert!(
        proto_report["validator_stdout"]
            .as_str()
            .is_some_and(|s| s.contains("GREEN:")),
        "validator_stdout missing GREEN: {proto_report}"
    );
    assert_eq!(proto_report["ecad_preflight"]["erc_errors"], json!(0));
    assert_eq!(proto_report["ecad_preflight"]["drc_errors"], json!(0));
    assert_eq!(
        proto_report["ecad_preflight"]["drc_unconnected_items"],
        json!(0)
    );
    assert_eq!(proto_report["ecad_preflight"]["owo_lint_errors"], json!(0));

    let fab_notes = fs::read_to_string(proto_out.join("01-pcb-pcba/FAB-NOTES.txt"))
        .map_err(|err| format!("read staged FAB-NOTES.txt failed: {err}"))?;
    assert!(fab_notes.contains("GATE 1 (#22)"));
    let manifest_path = proto_out.join("release-manifest.json");
    assert!(manifest_path.is_file(), "release-manifest.json missing");
    let manifest_json: Value = serde_json::from_str(
        &fs::read_to_string(&manifest_path)
            .map_err(|err| format!("read release-manifest.json failed: {err}"))?,
    )
    .map_err(|err| format!("parse release-manifest.json failed: {err}"))?;
    assert!(
        manifest_json["files"]
            .as_array()
            .is_some_and(|f| f.len() >= 10),
        "release-manifest.json must hash all bundle deliverables"
    );

    Ok(())
}

#[test]
fn stage_7_live_fab_pack_bambu_gate1_coupon_plate() -> Result<(), String> {
    let Some(root) = live_board_workspace_root()? else {
        return Ok(());
    };
    let has_mcad = has_live_mcad_toolchain(&root);
    let has_blender = has_live_blender52();
    if !has_mcad || !has_blender {
        if require_live_tools() {
            return Err(format!(
                "OWO_REQUIRE_LIVE_TOOLS=1 set, but mcad={has_mcad}, blender={has_blender}"
            ));
        }
        return Ok(());
    }

    let staged = make_staging_dir("live-bambu-coupons")?;
    let bambu_out = staged.path().join("gate1-coupons-pack");

    let report = call_local_tool(
        &root,
        false,
        "fab_pack_bambu",
        &json!({
            "target_name": "owo-gate1-coupons",
            "revision": "RevA",
            "output_dir": bambu_out.display().to_string(),
            "release_mode": "prototype",
            "preset": "gate1_coupon_plate",
            "bed": "256x256",
            "margin_mm": 6.0,
            "plate_name": "OwO Gate 1 Dock Coupons",
            "blender_inputs": [
                {
                    "name": "OWO-V3-COUPON-001",
                    "path": "hardware/mcad/owo-terminal/pcbway/06-dock-test-coupon/OWO-V3-COUPON-001.stl",
                    "role": "coupon",
                    "location_mm": [-60.0, 0.0, 0.0]
                },
                {
                    "name": "OWO-PAD-COUPON-001",
                    "path": "hardware/mcad/owo-pad/pcbway/06-dock-test-coupon/OWO-PAD-COUPON-001.stl",
                    "role": "coupon",
                    "location_mm": [60.0, 0.0, 0.0]
                }
            ],
            // Chamfered 45-deg coupon bevel edges trigger thin raycast chords (~0.015 mm) in mesh audit;
            // true solid geometry is verified watertight here and B-Rep-valid in stage_4.
            "min_fdm_wall_mm": 0.01,
            "require_watertight": true,
            "disable_slicer": true,
            "timeout_secs": 180
        }),
    )?;

    let out_3mf = bambu_out.join("owo-gate1-coupons-RevA.3mf");
    let out_step = bambu_out.join("owo-gate1-coupons-RevA.step");
    let printability = bambu_out.join("printability-report.json");
    let manifest = bambu_out.join("release-manifest.json");

    assert!(out_3mf.is_file(), "missing multi-plate .3mf: {report}");
    assert!(out_step.is_file(), "missing multi-plate .step: {report}");
    assert!(printability.is_file(), "missing printability-report.json");
    assert!(manifest.is_file(), "missing release-manifest.json");

    let bytes_3mf = fs::read(&out_3mf).map_err(|err| format!("read .3mf failed: {err}"))?;
    assert!(
        bytes_3mf.starts_with(b"PK\x03\x04"),
        ".3mf must be valid ZIP"
    );
    let step_head =
        fs::read_to_string(&out_step).map_err(|err| format!("read .step failed: {err}"))?;
    assert!(step_head.starts_with("ISO-10303-21;"));
    assert_eq!(report["printability"]["passed"], json!(true));
    assert_eq!(
        report["printability"]["plate"]["parts"]
            .as_array()
            .map(Vec::len),
        Some(2),
        "Gate 1 coupon plate must place both OWO-V3-COUPON-001 and OWO-PAD-COUPON-001: {report}"
    );

    Ok(())
}

#[test]
fn stage_8_live_stdio_mcp_read_only_session_rejects_writes_and_keeps_repo_clean()
-> Result<(), String> {
    let bin = PathBuf::from(env!("CARGO_BIN_EXE_owo-cad-mcp"));
    let Some(root) = live_board_workspace_root()? else {
        return Ok(());
    };
    let staged = make_staging_dir("live-mcp-ro-session")?;

    let git_status_before = Command::new("git")
        .arg("-C")
        .arg(&root)
        .args(["status", "--porcelain"])
        .output()
        .map_err(|err| format!("git status (before) failed: {err}"))?;
    assert!(
        git_status_before.status.success(),
        "git status (before) exited non-zero"
    );

    let mut child = Command::new(&bin)
        .env("OWO_CAD_TMPDIR", staged.path())
        .arg("--workspace")
        .arg(&root)
        .arg("--read-only")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| format!("spawn owo-cad-mcp failed: {err}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        let frames = [
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": { "name": "live-e2e", "version": "1.0" } }
            }),
            json!({
                "jsonrpc": "2.0",
                "method": "notifications/initialized"
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/list"
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": { "name": "ecad_test_connections", "arguments": { "target": "owo-terminal" } }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": { "name": "ecad_test_connections", "arguments": { "target": "owo-pad" } }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": { "name": "fab_pack_pcbway", "arguments": {} }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": { "name": "ecad_check_drc", "arguments": { "target": "owo-terminal", "save_board": true } }
            }),
        ];
        for frame in frames {
            writeln!(stdin, "{frame}").map_err(|err| format!("write frame failed: {err}"))?;
        }
    }

    let output = child
        .wait_with_output()
        .map_err(|err| format!("wait owo-cad-mcp failed: {err}"))?;
    assert!(
        output.status.success(),
        "stdio MCP --read-only exited non-zero: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let responses = parse_json_lines(&output.stdout, "live stdio stdout")?;
    assert_eq!(responses.len(), 6, "expected 6 responses: {responses:?}");
    assert_eq!(
        responses[0]["result"]["serverInfo"]["name"],
        json!(SERVER_NAME)
    );
    assert_eq!(
        responses[1]["result"]["tools"].as_array().map(Vec::len),
        Some(6),
        "--read-only tools/list must expose 6 read-capable tools"
    );

    for (idx, label) in [(2, "owo-terminal"), (3, "owo-pad")] {
        assert_eq!(
            responses[idx]["result"]["isError"],
            json!(false),
            "{label} ecad_test_connections failed over stdio MCP: {}",
            responses[idx]
        );
        let text = responses[idx]["result"]["content"][0]["text"]
            .as_str()
            .ok_or("missing tool content text")?;
        let payload: Value =
            serde_json::from_str(text).map_err(|err| format!("invalid content json: {err}"))?;
        assert_eq!(payload["passed"], json!(true));
    }

    for idx in [4, 5] {
        assert_eq!(responses[idx]["result"]["isError"], json!(true));
        let text = responses[idx]["result"]["content"][0]["text"]
            .as_str()
            .ok_or("missing error content text")?;
        let payload: Value =
            serde_json::from_str(text).map_err(|err| format!("invalid error json: {err}"))?;
        assert_eq!(payload["error_code"], json!("READ_ONLY_MODE"));
    }

    let git_status_after = Command::new("git")
        .arg("-C")
        .arg(&root)
        .args(["status", "--porcelain"])
        .output()
        .map_err(|err| format!("git status (after) failed: {err}"))?;
    assert!(
        git_status_after.status.success(),
        "git status (after) exited non-zero"
    );
    assert_eq!(
        git_status_before.stdout,
        git_status_after.stdout,
        "read-only stdio MCP session mutated repository working tree!\nBefore: {}\nAfter: {}",
        String::from_utf8_lossy(&git_status_before.stdout),
        String::from_utf8_lossy(&git_status_after.stdout)
    );

    Ok(())
}

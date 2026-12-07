//! Turnkey PCBWay (`01`–`05` unzipped directory tree) release packager and validator gate.

use std::ffi::OsString;
use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use owo_cad_core::connectivity::ConnectivityReport;
use owo_cad_core::linter::LintReport;
use owo_cad_fs::{
    DEFAULT_MAX_OUTPUT_BYTES, ProcessSpec, StagedTempDir, atomic_write_private, ensure_private_dir,
    resolve_staging_root, run_isolated_process,
};
use owo_kicad_compiler::{
    BomRow, DrcReport, ErcReport, FabNotesSpec, KicadRunner, PcbWayCamOutput, PcbWayCamRequest,
    RefilledBoard, render_fab_notes,
};
use owo_mcad_bridge::{
    BambuPlateRequest, McadBridgeConfig, McadTarget, build_bambu_3mf_plate, build_mcad,
};
use serde::{Deserialize, Serialize};

use crate::checks::{
    EcadPreflightSummary, check_banned_mpns, validate_black_and_gold_finish, verify_ecad_preflight,
    verify_strict_cpl_parity,
};
use crate::error::{FabPackError, FabPackResult};
use crate::gates::{
    GateSnapshot, ReleaseMode, default_gates_path, evaluate_release_gates, load_release_gates,
    validate_clean_path,
};
use crate::manifest::{BundleKind, ReleaseManifest, write_release_manifest};

/// Relative path from repository root to the canonical PCBWay release validator script.
pub const DEFAULT_PCBWAY_VALIDATOR_RELPATH: &str =
    ".claude/skills/pcbway-package/scripts/validate_pcbway_package.py";
/// Default wall-clock timeout for `validate_pcbway_package.py` subprocess execution.
pub const DEFAULT_VALIDATOR_TIMEOUT: Duration = Duration::from_secs(60);
/// Canonical PCB/PCBA directory name inside a PCBWay release bundle.
pub const DIR_PCB_PCBA: &str = "01-pcb-pcba";
/// Canonical CNC aluminum shell directory name inside a PCBWay release bundle.
pub const DIR_CNC_SHELL: &str = "02-cnc-aluminum-shell";
/// Canonical CNC weighted base directory name inside a PCBWay release bundle.
pub const DIR_CNC_BASE: &str = "03-cnc-weighted-base";
/// Canonical CNC/machined diffuser rim directory name inside a PCBWay release bundle.
pub const DIR_DIFFUSER_RIM: &str = "04-diffuser-rim";
/// Canonical MJF prototype mesh directory name inside a PCBWay release bundle.
pub const DIR_MJF_PROTOTYPE: &str = "05-mjf-prototype";

/// Required CNC directory triad validated by `validate_pcbway_package.py`.
const CNC_SUBDIRS: [&str; 3] = [DIR_CNC_SHELL, DIR_CNC_BASE, DIR_DIFFUSER_RIM];
/// Forbidden macOS shared system temp roots rejected fail-closed (`ADR-0015`).
const FORBIDDEN_SYSTEM_TEMP_ROOTS: [&str; 2] = ["/tmp", "/private/tmp"];
/// Deterministic allowlisted `PATH` passed to isolated Python validator subprocesses.
const VALIDATOR_ALLOWLIST_PATH: &str = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin";
/// Maximum trailing UTF-8 bytes copied into diagnostic excerpts.
const MAX_EXCERPT_BYTES: usize = 2048;
/// Maximum size in bytes read when copying single CAD/PCB deliverables (`256 MiB`).
const MAX_COPY_FILE_BYTES: u64 = 256 * 1024 * 1024;
/// POSIX permission mask checking any executable bit (`u+x`, `g+x`, `o+x`).
const EXECUTABLE_BIT_MASK: u32 = 0o111;

/// Packaging scope matching `validate_pcbway_package.py` CLI modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PcbWayScope {
    /// Full turnkey bundle (`01-pcb-pcba/` + `02`–`04` CNC dirs + optional `05-mjf-prototype/`).
    Full,
    /// PCB/PCBA prototype spin (`--pcb-only`: `01-pcb-pcba/` only).
    PcbOnly,
    /// MJF pre-CNC fit prototype spin (`--mjf-only`: `05-mjf-prototype/` only).
    MjfOnly,
}

/// Bundle of mandatory ECAD pre-flight reports verified before any PCBWay CAM export runs.
#[derive(Debug, Clone)]
pub struct EcadPreflightReports {
    /// Output of `#80` `connectivity-tests.toml` evaluation.
    pub connectivity: ConnectivityReport,
    /// Output of `#81` `kicad-cli sch erc`.
    pub erc: ErcReport,
    /// Output of `#81` `kicad-cli pcb drc`.
    pub drc: DrcReport,
    /// Output of `#80` OwO 7-Rule schematic & PCB linter.
    pub lint: LintReport,
}

/// Source of `01-pcb-pcba/` CAM deliverables for [`PcbPackInput`].
#[derive(Debug)]
pub enum PcbCamSource {
    /// Invoke `#81` [`KicadRunner::export_pcbway_cam`] directly from a [`RefilledBoard`] witness.
    ExportViaKicad {
        /// Serialized `kicad-cli` 10.x runner.
        runner: KicadRunner,
        /// Content-hash-verified refilled board witness.
        refilled_board: RefilledBoard,
        /// Optional schematic file for vector schematic PDF emission.
        sch_path: Option<PathBuf>,
    },
    /// Consume a pre-exported [`PcbWayCamOutput`] (e.g., from an earlier `#81` pass or fixture).
    PreExported(PcbWayCamOutput),
}

/// PCB/PCBA packaging inputs required when `scope` is [`PcbWayScope::Full`] or [`PcbWayScope::PcbOnly`].
#[derive(Debug)]
pub struct PcbPackInput {
    /// Filename prefix for release outputs (e.g., `"owo-mobo-v3"`).
    pub prefix: String,
    /// Locked Black & Gold fabrication notes specification (hold banner is stamped automatically in prototype mode).
    pub fab_notes: FabNotesSpec,
    /// Canonical BOM rows audited against the MPN banlist and strict 1:1 CPL parity.
    pub bom_rows: Vec<BomRow>,
    /// Mandatory ECAD pre-flight verification reports (`connectivity`, `ERC`, `DRC`, `OwO 7-rules`).
    pub preflight: EcadPreflightReports,
    /// CAM source producing `01-pcb-pcba/` files.
    pub cam_source: PcbCamSource,
}

/// Source of mechanical CNC (`02`–`04`) and MJF (`05`) deliverables for [`PcbWayPackRequest`].
#[derive(Debug, Clone)]
pub enum McadPackSource {
    /// Invoke `#83` [`owo_mcad_bridge::build_mcad`] (and optional [`build_bambu_3mf_plate`] for `.3mf`).
    BuildViaBridge {
        /// Target mechanical assembly (`Terminal` or `Pad`).
        target: McadTarget,
        /// Configured offline `uv` / `build123d` bridge.
        bridge_config: Box<McadBridgeConfig>,
        /// Whether to populate `05-mjf-prototype/` from exported `.stl`/`.3mf` meshes.
        include_mjf_prototype: bool,
        /// Optional Bambu `.3mf` plate request emitted directly into `05-mjf-prototype/`.
        mjf_3mf_request: Option<Box<BambuPlateRequest>>,
    },
    /// Copy and verify pre-built CNC directories (`02`–`04`) and optional MJF meshes (`05`).
    PreBuiltDir {
        /// Directory containing `02-cnc-aluminum-shell/`, `03-cnc-weighted-base/`, and `04-diffuser-rim/`.
        mcad_pcbway_dir: PathBuf,
        /// Optional `.3mf`/`.stl` mesh files copied into `05-mjf-prototype/`.
        mjf_mesh_paths: Vec<PathBuf>,
    },
}

/// Complete request to assemble, gate, sign, and validate a PCBWay turnkey release bundle.
#[derive(Debug)]
pub struct PcbWayPackRequest {
    /// Repository root containing `hardware/release-gates.toml` and `.claude/skills/pcbway-package/`.
    pub repo_root: PathBuf,
    /// Optional explicit path to `release-gates.toml` (defaults to `<repo_root>/hardware/release-gates.toml`).
    pub gates_path: Option<PathBuf>,
    /// Release mode (`Prototype` stamps Gate 1 hold banner; `Production` aborts on open blocking gates).
    pub release_mode: ReleaseMode,
    /// Packaging scope (`Full`, `PcbOnly`, or `MjfOnly`).
    pub scope: PcbWayScope,
    /// Target hardware identifier recorded in `release-manifest.json`.
    pub target_name: String,
    /// Release revision tag recorded in `release-manifest.json`.
    pub revision: String,
    /// Destination root directory receiving `01`–`05` unzipped folders and `release-manifest.json`.
    pub output_dir: PathBuf,
    /// PCB/PCBA inputs (required for `Full` and `PcbOnly`).
    pub pcb: Option<PcbPackInput>,
    /// Mechanical CNC/MJF inputs (required for `Full` and `MjfOnly`).
    pub mcad: Option<McadPackSource>,
    /// Optional explicit Python 3 executable path for invoking `validate_pcbway_package.py`.
    pub validator_python: Option<PathBuf>,
    /// Optional explicit `validate_pcbway_package.py` path.
    pub validator_script: Option<PathBuf>,
    /// Wall-clock timeout for `validate_pcbway_package.py`.
    pub validator_timeout: Duration,
}

/// Structured report returned by [`package_pcbway_release`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PcbWayPackReport {
    /// Root directory containing the validated PCBWay release bundle.
    pub output_dir: PathBuf,
    /// Scope packaged (`full`, `pcb_only`, or `mjf_only`).
    pub scope: PcbWayScope,
    /// Release mode (`prototype` or `production`).
    pub release_mode: ReleaseMode,
    /// Verified ECAD pre-flight summary (present for `Full` and `PcbOnly`).
    pub ecad_preflight: Option<EcadPreflightSummary>,
    /// Snapshot of declarative release gates from `hardware/release-gates.toml`.
    pub gate_snapshot: GateSnapshot,
    /// Path to the deterministic SHA-256 `release-manifest.json`.
    pub manifest_path: PathBuf,
    /// Full manifest content written to `release-manifest.json`.
    pub manifest: ReleaseManifest,
    /// Captured stdout from the final mandatory `validate_pcbway_package.py` run.
    pub validator_stdout: String,
    /// `true` when `validate_pcbway_package.py` exited `0` with `GREEN:`.
    pub validator_passed: bool,
}

/// Rejects paths targeting `/tmp` or `/private/tmp` (`ADR-0015`).
pub(crate) fn reject_forbidden_system_temp(path: &Path, label: &str) -> FabPackResult<()> {
    validate_clean_path(path, label)?;
    for forbidden in FORBIDDEN_SYSTEM_TEMP_ROOTS {
        if path.starts_with(Path::new(forbidden)) {
            return Err(FabPackError::InvalidRequest {
                reason: format!("{label} must not target forbidden system temp root `{forbidden}`"),
            });
        }
    }
    Ok(())
}

/// Stamps `hold_banner` onto a cloned [`FabNotesSpec`] without duplicating identical banner text.
pub fn stamp_hold_banner(spec: &FabNotesSpec, hold_banner: Option<&str>) -> FabNotesSpec {
    let mut updated = spec.clone();
    let Some(banner) = hold_banner.map(str::trim).filter(|b| !b.is_empty()) else {
        return updated;
    };
    updated.hold_banner = match &spec.hold_banner {
        Some(existing) if existing.contains(banner) => Some(existing.clone()),
        Some(existing) if !existing.trim().is_empty() => {
            Some(format!("{banner}\n\n{}", existing.trim_end()))
        }
        _ => Some(banner.to_owned()),
    };
    updated
}

/// Reads a bounded regular file (rejecting symlinks and 0-byte payloads).
fn read_non_empty_regular_file(path: &Path, context: &'static str) -> FabPackResult<Vec<u8>> {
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
    let file = File::open(path).map_err(|source| FabPackError::Io { context, source })?;
    let mut bytes = Vec::new();
    // saturating_add - read one extra byte beyond MAX_COPY_FILE_BYTES to detect oversized inputs.
    file.take(MAX_COPY_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|source| FabPackError::Io { context, source })?;
    if (bytes.len() as u64) > MAX_COPY_FILE_BYTES {
        return Err(FabPackError::PackageLayoutViolation {
            reason: format!(
                "file `{}` exceeds maximum size of {MAX_COPY_FILE_BYTES} bytes",
                path.display()
            ),
        });
    }
    if bytes.is_empty() {
        return Err(FabPackError::PackageLayoutViolation {
            reason: format!("zero-byte file rejected: {}", path.display()),
        });
    }
    Ok(bytes)
}

/// Copies a regular non-empty file into `dest_dir/filename` via `owo_cad_fs::atomic_write_private`.
fn copy_file_atomic(src: &Path, dest_dir: &Path, filename: &str) -> FabPackResult<PathBuf> {
    let bytes = read_non_empty_regular_file(src, "read artifact for release copy")?;
    Ok(atomic_write_private(dest_dir, filename, &bytes)?)
}

/// Verifies that a STEP file declares exactly one `MANIFOLD_SOLID_BREP` solid body.
fn verify_single_body_step(step_path: &Path) -> FabPackResult<()> {
    let bytes = read_non_empty_regular_file(step_path, "read CNC STEP file")?;
    let text = String::from_utf8_lossy(&bytes);
    let solid_count = text.matches("MANIFOLD_SOLID_BREP").count();
    if solid_count != 1 {
        return Err(FabPackError::PackageLayoutViolation {
            reason: format!(
                "CNC STEP `{}` must contain exactly 1 MANIFOLD_SOLID_BREP solid body (found {solid_count})",
                step_path.display()
            ),
        });
    }
    Ok(())
}

/// Copies and validates one CNC directory (`02`–`04`), enforcing at least one single-body `.step`
/// and one non-empty 2D engineering drawing `.pdf`.
fn populate_cnc_dir(src_dir: &Path, dest_dir: &Path, dir_label: &str) -> FabPackResult<()> {
    if !src_dir.is_dir() {
        return Err(FabPackError::PackageLayoutViolation {
            reason: format!(
                "missing source CNC directory `{dir_label}` at {}",
                src_dir.display()
            ),
        });
    }
    ensure_private_dir(dest_dir)?;

    let mut entries: Vec<PathBuf> = Vec::new();
    for entry_res in fs::read_dir(src_dir).map_err(|source| FabPackError::Io {
        context: "read source CNC directory",
        source,
    })? {
        let entry = entry_res.map_err(|source| FabPackError::Io {
            context: "iterate source CNC directory",
            source,
        })?;
        entries.push(entry.path());
    }
    entries.sort();

    let mut step_count = 0_usize;
    let mut pdf_count = 0_usize;

    for path in entries {
        let meta = fs::symlink_metadata(&path).map_err(|source| FabPackError::Io {
            context: "inspect source CNC entry",
            source,
        })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            continue;
        }
        let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
            continue;
        };
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if ext.eq_ignore_ascii_case("step") || ext.eq_ignore_ascii_case("stp") {
            verify_single_body_step(&path)?;
            copy_file_atomic(&path, dest_dir, name)?;
            step_count += 1;
        } else if ext.eq_ignore_ascii_case("pdf") {
            let bytes = read_non_empty_regular_file(&path, "read CNC 2D PDF")?;
            if !bytes.starts_with(b"%PDF-") {
                return Err(FabPackError::PackageLayoutViolation {
                    reason: format!("CNC 2D drawing `{}` lacks `%PDF-` header", path.display()),
                });
            }
            atomic_write_private(dest_dir, name, &bytes)?;
            pdf_count += 1;
        }
    }

    if step_count == 0 {
        return Err(FabPackError::PackageLayoutViolation {
            reason: format!("{dir_label}: missing single-body .step/.stp 3D model"),
        });
    }
    if pdf_count == 0 {
        return Err(FabPackError::PackageLayoutViolation {
            reason: format!("{dir_label}: missing 2D engineering drawing .pdf"),
        });
    }
    Ok(())
}

/// Populates `05-mjf-prototype/` from one or more `.3mf`/`.stl` mesh files.
fn populate_mjf_dir(mesh_paths: &[PathBuf], dest_dir: &Path) -> FabPackResult<()> {
    ensure_private_dir(dest_dir)?;
    let mut copied = 0_usize;
    for path in mesh_paths {
        let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
            continue;
        };
        if !ext.eq_ignore_ascii_case("3mf") && !ext.eq_ignore_ascii_case("stl") {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        copy_file_atomic(path, dest_dir, name)?;
        copied += 1;
    }
    if copied == 0 {
        return Err(FabPackError::PackageLayoutViolation {
            reason: format!("{DIR_MJF_PROTOTYPE}: requires at least one .3mf or .stl mesh"),
        });
    }
    Ok(())
}

/// Checks whether `path` is an existing regular file with at least one POSIX execute bit set.
fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    meta.is_file() && (meta.permissions().mode() & EXECUTABLE_BIT_MASK) != 0
}

/// Discovers a `python3` executable for running `validate_pcbway_package.py`.
fn resolve_python3(explicit: Option<&Path>) -> FabPackResult<PathBuf> {
    if let Some(path) = explicit {
        validate_clean_path(path, "validator_python")?;
        if is_executable_file(path) {
            return Ok(path.to_path_buf());
        }
        return Err(FabPackError::InvalidRequest {
            reason: format!("validator_python is not executable: {}", path.display()),
        });
    }
    for candidate in [
        "/opt/homebrew/bin/python3",
        "/usr/local/bin/python3",
        "/usr/bin/python3",
    ] {
        let p = Path::new(candidate);
        if is_executable_file(p) {
            return Ok(p.to_path_buf());
        }
    }
    if let Some(path_env) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_env) {
            let candidate = dir.join("python3");
            if is_executable_file(&candidate) {
                return Ok(candidate);
            }
        }
    }
    Err(FabPackError::InvalidRequest {
        reason: "unable to locate executable `python3` to run validate_pcbway_package.py"
            .to_owned(),
    })
}

/// Returns a bounded trailing UTF-8 excerpt from `bytes`.
fn trailing_excerpt(bytes: &[u8]) -> String {
    // saturating_sub - keep trailing MAX_EXCERPT_BYTES when output exceeds diagnostic cap.
    let start = bytes.len().saturating_sub(MAX_EXCERPT_BYTES);
    String::from_utf8_lossy(&bytes[start..]).trim().to_owned()
}

/// Executes `validate_pcbway_package.py` via `owo_cad_fs::run_isolated_process` as the final mandatory GREEN gate.
pub fn run_pcbway_validator(
    release_dir: &Path,
    scope: PcbWayScope,
    validator_script: &Path,
    python_bin: Option<&Path>,
    timeout: Duration,
) -> FabPackResult<String> {
    reject_forbidden_system_temp(release_dir, "release_dir")?;
    validate_clean_path(validator_script, "validator_script")?;
    if !validator_script.is_file() {
        return Err(FabPackError::InvalidRequest {
            reason: format!(
                "validate_pcbway_package.py not found at {}",
                validator_script.display()
            ),
        });
    }
    let python = resolve_python3(python_bin)?;

    let mut args = vec![validator_script.as_os_str().to_os_string()];
    match scope {
        PcbWayScope::Full => {}
        PcbWayScope::PcbOnly => args.push(OsString::from("--pcb-only")),
        PcbWayScope::MjfOnly => args.push(OsString::from("--mjf-only")),
    }
    args.push(release_dir.as_os_str().to_os_string());

    let mut spec = ProcessSpec::new(python, timeout);
    spec.args = args;
    spec.env_allowlist = vec![
        (
            OsString::from("PATH"),
            OsString::from(VALIDATOR_ALLOWLIST_PATH),
        ),
        (OsString::from("PYTHONNOUSERSITE"), OsString::from("1")),
        (
            OsString::from("PYTHONDONTWRITEBYTECODE"),
            OsString::from("1"),
        ),
        (OsString::from("LANG"), OsString::from("C.UTF-8")),
        (OsString::from("LC_ALL"), OsString::from("C.UTF-8")),
    ];
    spec.max_stdout_bytes = DEFAULT_MAX_OUTPUT_BYTES;
    spec.max_stderr_bytes = DEFAULT_MAX_OUTPUT_BYTES;

    let output = run_isolated_process(&spec)?;
    let stdout_excerpt = trailing_excerpt(&output.stdout);
    let stderr_excerpt = trailing_excerpt(&output.stderr);

    if !output.success() || !stdout_excerpt.contains("GREEN:") {
        return Err(FabPackError::ValidatorFailed {
            exit_code: output.exit_code,
            signal: output.signal,
            stdout_excerpt,
            stderr_excerpt,
        });
    }

    Ok(stdout_excerpt)
}

/// Validates and stages `01-pcb-pcba/` from `pcb` input (invoking `#81` or copying pre-exported files).
fn stage_pcb_pcba(
    pcb: &PcbPackInput,
    pcb_out_dir: &Path,
    hold_banner: Option<&str>,
) -> FabPackResult<EcadPreflightSummary> {
    let preflight_summary = verify_ecad_preflight(
        &pcb.preflight.connectivity,
        &pcb.preflight.erc,
        &pcb.preflight.drc,
        &pcb.preflight.lint,
    )?;

    check_banned_mpns(&pcb.bom_rows)?;

    let stamped_fab_notes_spec = stamp_hold_banner(&pcb.fab_notes, hold_banner);
    let rendered_fab_notes = render_fab_notes(&stamped_fab_notes_spec);
    validate_black_and_gold_finish(&rendered_fab_notes, "FAB-NOTES.txt")?;

    ensure_private_dir(pcb_out_dir)?;

    let cam_output = match &pcb.cam_source {
        PcbCamSource::ExportViaKicad {
            runner,
            refilled_board,
            sch_path,
        } => {
            let cam_req = PcbWayCamRequest {
                prefix: pcb.prefix.clone(),
                output_dir: pcb_out_dir.to_path_buf(),
                fab_notes: stamped_fab_notes_spec,
                bom_rows: pcb.bom_rows.clone(),
                sch_path: sch_path.clone(),
            };
            runner.export_pcbway_cam(refilled_board, &cam_req)?
        }
        PcbCamSource::PreExported(existing) => {
            copy_pre_exported_cam_files(existing, pcb_out_dir)?;
            existing.clone()
        }
    };

    verify_strict_cpl_parity(&pcb.bom_rows, &cam_output.cpl_rows)?;

    let final_fab_notes_path = pcb_out_dir.join("FAB-NOTES.txt");
    let final_fab_bytes = read_non_empty_regular_file(
        &final_fab_notes_path,
        "read final 01-pcb-pcba/FAB-NOTES.txt",
    )?;
    let final_fab_text =
        String::from_utf8(final_fab_bytes).map_err(|_| FabPackError::PackageLayoutViolation {
            reason: "01-pcb-pcba/FAB-NOTES.txt is not valid UTF-8".to_owned(),
        })?;
    validate_black_and_gold_finish(&final_fab_text, "01-pcb-pcba/FAB-NOTES.txt")?;
    if let Some(banner) = hold_banner.map(str::trim).filter(|b| !b.is_empty())
        && !final_fab_text.contains(banner)
    {
        return Err(FabPackError::PackageLayoutViolation {
            reason: "01-pcb-pcba/FAB-NOTES.txt missing mandatory verbatim Gate 1 hold banner"
                .to_owned(),
        });
    }

    Ok(preflight_summary)
}

/// Copies pre-exported `01-pcb-pcba/` artifacts into `pcb_out_dir` if they live elsewhere.
fn copy_pre_exported_cam_files(
    existing: &PcbWayCamOutput,
    pcb_out_dir: &Path,
) -> FabPackResult<()> {
    let mut paths = vec![
        &existing.gerber_zip_path,
        &existing.fab_notes_path,
        &existing.bom_csv_path,
        &existing.cpl_csv_path,
        &existing.assembly_top_pdf_path,
        &existing.assembly_bottom_pdf_path,
    ];
    if let Some(sch_pdf) = &existing.schematic_pdf_path {
        paths.push(sch_pdf);
    }

    let canonical_dest = pcb_out_dir
        .canonicalize()
        .unwrap_or_else(|_| pcb_out_dir.to_path_buf());

    for src in paths {
        let Some(name) = src.file_name().and_then(|n| n.to_str()) else {
            return Err(FabPackError::PackageLayoutViolation {
                reason: format!("invalid pre-exported CAM artifact path: {}", src.display()),
            });
        };
        let already_in_place = src
            .parent()
            .and_then(|p| p.canonicalize().ok())
            .is_some_and(|p| p == canonical_dest);
        if !already_in_place {
            copy_file_atomic(src, pcb_out_dir, name)?;
        }
    }
    Ok(())
}

/// Populates CNC (`02`–`04`) and/or MJF (`05-mjf-prototype/`) directories from [`McadPackSource`].
fn stage_mcad_dirs(
    mcad: &McadPackSource,
    scope: PcbWayScope,
    repo_root: &Path,
    output_dir: &Path,
) -> FabPackResult<()> {
    match mcad {
        McadPackSource::BuildViaBridge {
            target,
            bridge_config,
            include_mjf_prototype,
            mjf_3mf_request,
        } => {
            let staging_root = resolve_staging_root(repo_root)?;
            let staged_build = StagedTempDir::create(&staging_root, "owo-fab-mcad")?;
            let build_report = build_mcad(
                bridge_config,
                &owo_mcad_bridge::BuildMcadRequest {
                    target: *target,
                    output_dir: staged_build.path().to_path_buf(),
                    offline: false,
                },
            )?;
            if build_report.interference_count > 0 {
                return Err(FabPackError::PreflightFailed {
                    gate: "mcad_brep_interference",
                    details: vec![format!(
                        "MCAD build reported {} OpenCASCADE B-Rep interference(s)",
                        build_report.interference_count
                    )],
                });
            }

            let built_pcbway = staged_build.path().join("pcbway");
            if scope == PcbWayScope::Full {
                for dirname in CNC_SUBDIRS {
                    populate_cnc_dir(
                        &built_pcbway.join(dirname),
                        &output_dir.join(dirname),
                        dirname,
                    )?;
                }
            }

            if scope == PcbWayScope::MjfOnly || *include_mjf_prototype {
                let mut mjf_meshes: Vec<PathBuf> = build_report
                    .parts
                    .iter()
                    .filter_map(|part| part.stl_path.clone())
                    .collect();

                if let Some(plate_req) = mjf_3mf_request {
                    let plate_report = build_bambu_3mf_plate(bridge_config, plate_req)?;
                    mjf_meshes.push(plate_report.output_3mf);
                }

                populate_mjf_dir(&mjf_meshes, &output_dir.join(DIR_MJF_PROTOTYPE))?;
            }
        }
        McadPackSource::PreBuiltDir {
            mcad_pcbway_dir,
            mjf_mesh_paths,
        } => {
            validate_clean_path(mcad_pcbway_dir, "mcad_pcbway_dir")?;
            if scope == PcbWayScope::Full {
                for dirname in CNC_SUBDIRS {
                    populate_cnc_dir(
                        &mcad_pcbway_dir.join(dirname),
                        &output_dir.join(dirname),
                        dirname,
                    )?;
                }
            }
            if scope == PcbWayScope::MjfOnly || !mjf_mesh_paths.is_empty() {
                populate_mjf_dir(mjf_mesh_paths, &output_dir.join(DIR_MJF_PROTOTYPE))?;
            }
        }
    }
    Ok(())
}

/// Orchestrates a complete turnkey PCBWay release bundle (`01`–`05` unzipped dirs, zero top-level
/// ZIP, zero 0-byte files, Gate 1 `#22` enforcement, SHA-256 `release-manifest.json`, and final
/// mandatory `validate_pcbway_package.py` GREEN gate).
pub fn package_pcbway_release(request: &PcbWayPackRequest) -> FabPackResult<PcbWayPackReport> {
    validate_clean_path(&request.repo_root, "repo_root")?;
    reject_forbidden_system_temp(&request.output_dir, "output_dir")?;
    if request.target_name.trim().is_empty() || request.revision.trim().is_empty() {
        return Err(FabPackError::InvalidRequest {
            reason: "target_name and revision must be non-empty".to_owned(),
        });
    }

    // Evaluate gates before any external tool runs or output_dir is created so blocked production
    // releases leave zero partial directories on disk.
    let gates_path = request
        .gates_path
        .clone()
        .unwrap_or_else(|| default_gates_path(&request.repo_root));
    let gates_config = load_release_gates(&gates_path)?;
    let gates_label = gates_path
        .strip_prefix(&request.repo_root)
        .unwrap_or(&gates_path)
        .display()
        .to_string();
    let gate_eval = evaluate_release_gates(&gates_config, request.release_mode, gates_label)?;

    if matches!(request.scope, PcbWayScope::Full | PcbWayScope::PcbOnly) && request.pcb.is_none() {
        return Err(FabPackError::InvalidRequest {
            reason: "pcb input is required for Full and PcbOnly PCBWay packaging".to_owned(),
        });
    }
    if matches!(request.scope, PcbWayScope::Full | PcbWayScope::MjfOnly) && request.mcad.is_none() {
        return Err(FabPackError::InvalidRequest {
            reason: "mcad input is required for Full and MjfOnly PCBWay packaging".to_owned(),
        });
    }

    let ecad_preflight = if let Some(pcb) = &request.pcb
        && matches!(request.scope, PcbWayScope::Full | PcbWayScope::PcbOnly)
    {
        let summary = stage_pcb_pcba(
            pcb,
            &request.output_dir.join(DIR_PCB_PCBA),
            gate_eval.hold_banner.as_deref(),
        )?;
        Some(summary)
    } else {
        None
    };

    ensure_private_dir(&request.output_dir)?;

    if let Some(mcad) = &request.mcad
        && matches!(request.scope, PcbWayScope::Full | PcbWayScope::MjfOnly)
    {
        stage_mcad_dirs(mcad, request.scope, &request.repo_root, &request.output_dir)?;
    }

    let (manifest_path, manifest) = write_release_manifest(
        &request.output_dir,
        BundleKind::PcbWayTurnkey,
        &request.target_name,
        &request.revision,
        request.release_mode,
        gate_eval.snapshot.clone(),
        true,
    )?;

    let validator_script = request
        .validator_script
        .clone()
        .unwrap_or_else(|| request.repo_root.join(DEFAULT_PCBWAY_VALIDATOR_RELPATH));
    let validator_stdout = run_pcbway_validator(
        &request.output_dir,
        request.scope,
        &validator_script,
        request.validator_python.as_deref(),
        request.validator_timeout,
    )?;

    Ok(PcbWayPackReport {
        output_dir: request.output_dir.clone(),
        scope: request.scope,
        release_mode: request.release_mode,
        ecad_preflight,
        gate_snapshot: gate_eval.snapshot,
        manifest_path,
        manifest,
        validator_stdout,
        validator_passed: true,
    })
}

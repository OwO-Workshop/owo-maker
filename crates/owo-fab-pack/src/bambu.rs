//! Bambu Lab 3D print bundle packager gated on `#84` Blender checks with graceful `BambuStudio` CLI degradation.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use owo_blender_bridge::{BlenderBridge, BlenderJobReport, BlenderJobSpec};
use owo_cad_fs::{
    DEFAULT_MAX_OUTPUT_BYTES, ProcessSpec, StagedTempDir, atomic_write_private, ensure_private_dir,
    resolve_staging_root, run_isolated_process,
};
use owo_mcad_bridge::{
    BambuPlateReport, BambuPlateRequest, McadBridgeConfig, build_bambu_3mf_plate,
};
use serde::{Deserialize, Serialize};

use crate::checks::{
    BambuPrintGateThresholds, BambuPrintabilitySummary, verify_bambu_blender_preflight,
};
use crate::error::{FabPackError, FabPackResult};
use crate::gates::{
    GateSnapshot, ReleaseMode, default_gates_path, evaluate_release_gates, load_release_gates,
    validate_clean_path,
};
use crate::manifest::{BundleKind, ReleaseManifest, sha256_hex_file, write_release_manifest};
use crate::pcbway::reject_forbidden_system_temp;

/// Environment variable overriding `BambuStudio` CLI binary discovery.
pub const ENV_BAMBU_STUDIO_CLI: &str = "BAMBU_STUDIO_CLI";
/// Standard macOS application bundle CLI path for Bambu Studio.
pub const DEFAULT_MACOS_BAMBU_STUDIO_BIN: &str =
    "/Applications/BambuStudio.app/Contents/MacOS/BambuStudio";
/// Executable name searched on `PATH` when `BAMBU_STUDIO_CLI` and the macOS `.app` path are absent.
pub const BAMBU_STUDIO_PATH_NAME: &str = "bambu-studio";
/// Default wall-clock timeout for optional `BambuStudio --slice 0 --export-3mf` slicing.
pub const DEFAULT_SLICER_TIMEOUT: Duration = Duration::from_secs(180);
/// Canonical printability audit filename emitted inside every Bambu Lab print bundle.
pub const PRINTABILITY_REPORT_FILENAME: &str = "printability-report.json";
/// Deterministic allowlisted `PATH` passed to isolated `BambuStudio` subprocesses.
const SLICER_ALLOWLIST_PATH: &str = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin";
/// Maximum trailing UTF-8 bytes copied into slicer error excerpts.
const MAX_EXCERPT_BYTES: usize = 2048;
/// POSIX permission mask checking any executable bit (`u+x`, `g+x`, `o+x`).
const EXECUTABLE_BIT_MASK: u32 = 0o111;

/// Strategy for locating the optional `BambuStudio` CLI executable.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum BambuSlicerDiscovery {
    /// Standard discovery order: `BAMBU_STUDIO_CLI` -> `/Applications/BambuStudio.app/Contents/MacOS/BambuStudio` -> `bambu-studio` on `PATH`.
    #[default]
    AutoDetect,
    /// Use an explicit executable path (fails if absent when explicitly forced, or degrades if `None`).
    Explicit(PathBuf),
    /// Force clean `{"slicer_available": false}` degradation regardless of host installation.
    ForceAbsent,
}

/// Source of the `#84` headless Blender verification report gating Bambu Lab packaging.
#[derive(Debug)]
pub enum BambuBlenderGateSource {
    /// Invoke `#84` [`BlenderBridge::run_job`] live in a single batched headless Blender 5.2 LTS run.
    RunViaBridge {
        /// Configured headless Blender bridge.
        bridge: BlenderBridge,
        /// Batched mesh-audit + BVH collision job specification.
        job_spec: BlenderJobSpec,
    },
    /// Verify a precomputed [`BlenderJobReport`] against the exact same fail-closed printability gates.
    Precomputed(BlenderJobReport),
}

/// Source of the multi-part `.3mf` and paired multi-body `.step` plate deliverables (`#83`).
#[derive(Debug, Clone)]
pub enum BambuPlateSource {
    /// Invoke `#83` [`owo_mcad_bridge::build_bambu_3mf_plate`] (`bambu_3mf.py`).
    BuildViaBridge {
        /// Configured offline `uv` / `build123d` bridge.
        bridge_config: McadBridgeConfig,
        /// Bambu plate request (supports [`owo_mcad_bridge::BambuPlatePreset::Gate1CouponPlate`]).
        plate_request: BambuPlateRequest,
    },
    /// Consume an already-built [`BambuPlateReport`] whose `.3mf` and `.step` files exist inside `output_dir`.
    PreBuilt(BambuPlateReport),
}

/// Complete request to gate, build, optionally slice, and sign a Bambu Lab 3D print release bundle.
#[derive(Debug)]
pub struct BambuBundleRequest {
    /// Repository root containing `hardware/release-gates.toml`.
    pub repo_root: PathBuf,
    /// Optional explicit path to `release-gates.toml` (defaults to `<repo_root>/hardware/release-gates.toml`).
    pub gates_path: Option<PathBuf>,
    /// Release mode (`Prototype` allows open Gate 1 `#22` hold; `Production` aborts with `GateBlocked`).
    pub release_mode: ReleaseMode,
    /// Target hardware identifier recorded in `release-manifest.json`.
    pub target_name: String,
    /// Release revision label recorded in `release-manifest.json`.
    pub revision: String,
    /// Destination directory receiving `.3mf`, `.step`, optional sliced `.3mf`, `printability-report.json`, and `release-manifest.json`.
    pub output_dir: PathBuf,
    /// Hard `#84` Blender manifold, FDM wall-thickness, overhang, and BVH collision gate input.
    pub blender_gate: BambuBlenderGateSource,
    /// Printability threshold configuration (`>= 0.80 mm` FDM wall default).
    pub thresholds: BambuPrintGateThresholds,
    /// `#83` `bambu_3mf.py` plate builder input.
    pub plate_source: BambuPlateSource,
    /// Optional `BambuStudio` CLI discovery strategy.
    pub slicer_discovery: BambuSlicerDiscovery,
    /// Wall-clock timeout for optional `BambuStudio --slice 0 --export-3mf` slicing.
    pub slicer_timeout: Duration,
}

/// Machine-readable `printability-report.json` payload emitted alongside every Bambu Lab print bundle.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PrintabilityReport {
    /// Report schema version (`1`).
    pub schema_version: u32,
    /// Target hardware identifier.
    pub target: String,
    /// Revision identifier.
    pub revision: String,
    /// `true` when every mandatory Blender manifold, FDM wall-thickness, overhang, and BVH gate passed.
    pub passed: bool,
    /// Verified Blender printability summary.
    pub blender_audit: BambuPrintabilitySummary,
    /// Generated Tier 1 + Tier 2 `.3mf` + paired `.step` plate summary.
    pub plate: BambuPlateReport,
    /// `true` when `BambuStudio` CLI was found and executed `--slice 0 --export-3mf`; `false` on clean degradation.
    pub slicer_available: bool,
    /// Resolved `BambuStudio` CLI path when `slicer_available == true`.
    pub slicer_binary: Option<PathBuf>,
    /// Output path of the sliced `.3mf` archive when `slicer_available == true`.
    pub sliced_3mf_path: Option<PathBuf>,
    /// Lowercase SHA-256 hex digest of the sliced `.3mf` archive when `slicer_available == true`.
    pub sliced_3mf_sha256: Option<String>,
}

/// Structured report returned by [`package_bambu_bundle`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BambuBundleReport {
    /// Root directory of the generated Bambu Lab print bundle.
    pub output_dir: PathBuf,
    /// Release mode (`prototype` or `production`).
    pub release_mode: ReleaseMode,
    /// Snapshot of declarative release gates from `hardware/release-gates.toml`.
    pub gate_snapshot: GateSnapshot,
    /// Path to `printability-report.json`.
    pub printability_report_path: PathBuf,
    /// Full printability report written to disk.
    pub printability: PrintabilityReport,
    /// `true` when `BambuStudio` CLI executed `--slice 0 --export-3mf`; `false` when absent.
    pub slicer_available: bool,
    /// Resolved `BambuStudio` binary path when `slicer_available == true`.
    pub slicer_binary: Option<PathBuf>,
    /// Sliced `.3mf` path when `slicer_available == true`.
    pub sliced_3mf_path: Option<PathBuf>,
    /// Path to deterministic SHA-256 `release-manifest.json`.
    pub manifest_path: PathBuf,
    /// Full manifest written to `release-manifest.json`.
    pub manifest: ReleaseManifest,
}

/// Returns `true` when `path` is an existing regular file with at least one POSIX execute bit set.
fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    meta.is_file() && (meta.permissions().mode() & EXECUTABLE_BIT_MASK) != 0
}

/// Auto-detects the optional `BambuStudio` CLI binary in locked order:
/// `BAMBU_STUDIO_CLI` -> `/Applications/BambuStudio.app/Contents/MacOS/BambuStudio` -> `bambu-studio` on `PATH`.
pub fn detect_bambu_studio_cli() -> Option<PathBuf> {
    let env_override = std::env::var_os(ENV_BAMBU_STUDIO_CLI);
    let path_env = std::env::var_os("PATH");
    detect_bambu_studio_cli_with_seams(
        env_override.as_deref(),
        Path::new(DEFAULT_MACOS_BAMBU_STUDIO_BIN),
        path_env.as_deref(),
    )
}

/// Testable seam for [`detect_bambu_studio_cli`] accepting explicit env, `.app`, and `PATH` values.
pub fn detect_bambu_studio_cli_with_seams(
    env_override: Option<&OsStr>,
    macos_app_path: &Path,
    path_env: Option<&OsStr>,
) -> Option<PathBuf> {
    if let Some(raw_env) = env_override {
        let trimmed = raw_env.to_string_lossy().trim().to_owned();
        if !trimmed.is_empty() {
            let candidate = PathBuf::from(&trimmed);
            if validate_clean_path(&candidate, ENV_BAMBU_STUDIO_CLI).is_ok()
                && is_executable_file(&candidate)
            {
                return Some(candidate);
            }
        }
    }

    if is_executable_file(macos_app_path) {
        return Some(macos_app_path.to_path_buf());
    }

    if let Some(paths) = path_env {
        for dir in std::env::split_paths(paths) {
            let candidate = dir.join(BAMBU_STUDIO_PATH_NAME);
            if is_executable_file(&candidate) {
                return Some(candidate);
            }
        }
    }

    None
}

/// Builds the exact headless Bambu Studio CLI argument vector (`--slice 0 --export-3mf <out> <in>`).
pub fn build_bambu_studio_slice_args(input_3mf: &Path, output_sliced_3mf: &Path) -> Vec<OsString> {
    vec![
        OsString::from("--slice"),
        OsString::from("0"),
        OsString::from("--export-3mf"),
        output_sliced_3mf.as_os_str().to_os_string(),
        input_3mf.as_os_str().to_os_string(),
    ]
}

/// Derives the deterministic `<stem>-sliced.3mf` destination path inside `output_dir`.
fn derive_sliced_3mf_path(output_dir: &Path, input_3mf: &Path) -> PathBuf {
    let stem = input_3mf
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("plate");
    output_dir.join(format!("{stem}-sliced.3mf"))
}

/// Returns a bounded trailing UTF-8 diagnostic excerpt prioritizing stderr over stdout.
fn extract_excerpt(stderr: &[u8], stdout: &[u8]) -> String {
    let source = if stderr.iter().any(|b| !b.is_ascii_whitespace()) {
        stderr
    } else {
        stdout
    };
    // saturating_sub - keep trailing MAX_EXCERPT_BYTES when slicer output exceeds cap.
    let start = source.len().saturating_sub(MAX_EXCERPT_BYTES);
    String::from_utf8_lossy(&source[start..]).trim().to_owned()
}

/// Executes `BambuStudio --slice 0 --export-3mf` inside an isolated process group (`owo-cad-fs`).
fn run_bambu_studio_slicer(
    binary: &Path,
    repo_root: &Path,
    input_3mf: &Path,
    output_sliced_3mf: &Path,
    timeout: Duration,
) -> FabPackResult<(PathBuf, String)> {
    let staging_root = resolve_staging_root(repo_root)?;
    let staged_env = StagedTempDir::create(&staging_root, "owo-bambu-slice")?;
    let staged_home = staged_env.path().as_os_str().to_os_string();

    let mut spec = ProcessSpec::new(binary, timeout);
    spec.args = build_bambu_studio_slice_args(input_3mf, output_sliced_3mf);
    spec.env_allowlist = vec![
        (
            OsString::from("PATH"),
            OsString::from(SLICER_ALLOWLIST_PATH),
        ),
        (OsString::from("HOME"), staged_home.clone()),
        (OsString::from("TMPDIR"), staged_home.clone()),
        (OsString::from("XDG_CONFIG_HOME"), staged_home.clone()),
        (OsString::from("XDG_CACHE_HOME"), staged_home),
        (OsString::from("LANG"), OsString::from("C.UTF-8")),
        (OsString::from("LC_ALL"), OsString::from("C.UTF-8")),
    ];
    spec.max_stdout_bytes = DEFAULT_MAX_OUTPUT_BYTES;
    spec.max_stderr_bytes = DEFAULT_MAX_OUTPUT_BYTES;

    let output = run_isolated_process(&spec)?;
    if !output.success() {
        return Err(FabPackError::BambuSlicerFailed {
            binary: binary.to_path_buf(),
            exit_code: output.exit_code,
            signal: output.signal,
            stderr_excerpt: extract_excerpt(&output.stderr, &output.stdout),
        });
    }

    if !output_sliced_3mf.is_file() {
        return Err(FabPackError::BambuSlicerFailed {
            binary: binary.to_path_buf(),
            exit_code: output.exit_code,
            signal: output.signal,
            stderr_excerpt: format!(
                "slicer exited 0 but did not emit expected sliced archive `{}`",
                output_sliced_3mf.display()
            ),
        });
    }

    let (bytes, sha256) = sha256_hex_file(output_sliced_3mf)?;
    if bytes == 0 {
        return Err(FabPackError::BambuSlicerFailed {
            binary: binary.to_path_buf(),
            exit_code: output.exit_code,
            signal: output.signal,
            stderr_excerpt: format!(
                "slicer emitted zero-byte archive at `{}`",
                output_sliced_3mf.display()
            ),
        });
    }

    Ok((output_sliced_3mf.to_path_buf(), sha256))
}

/// Orchestrates a complete Bambu Lab 3D print bundle: enforces `hardware/release-gates.toml`,
/// verifies `#84` Blender manifold / `>= 0.80 mm` FDM wall / overhang / BVH zero-collision gates,
/// invokes `#83` `bambu_3mf.py`, optionally slices via `BambuStudio --slice 0 --export-3mf`
/// (degrading cleanly to `{"slicer_available": false}` when absent), and emits
/// `printability-report.json` + deterministic SHA-256 `release-manifest.json`.
pub fn package_bambu_bundle(request: &BambuBundleRequest) -> FabPackResult<BambuBundleReport> {
    validate_clean_path(&request.repo_root, "repo_root")?;
    reject_forbidden_system_temp(&request.output_dir, "output_dir")?;
    if request.target_name.trim().is_empty() || request.revision.trim().is_empty() {
        return Err(FabPackError::InvalidRequest {
            reason: "target_name and revision must be non-empty".to_owned(),
        });
    }

    // Evaluate gates before running Blender or creating output_dir so blocked production releases
    // leave zero partial artifacts on disk.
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

    let blender_report = match &request.blender_gate {
        BambuBlenderGateSource::RunViaBridge { bridge, job_spec } => bridge.run_job(job_spec)?,
        BambuBlenderGateSource::Precomputed(report) => report.clone(),
    };
    let blender_audit = verify_bambu_blender_preflight(&blender_report, &request.thresholds)?;

    ensure_private_dir(&request.output_dir)?;

    let plate_report = match &request.plate_source {
        BambuPlateSource::BuildViaBridge {
            bridge_config,
            plate_request,
        } => build_bambu_3mf_plate(bridge_config, plate_request)?,
        BambuPlateSource::PreBuilt(report) => {
            if !report.output_3mf.is_file() || !report.output_step.is_file() {
                return Err(FabPackError::PackageLayoutViolation {
                    reason: format!(
                        "pre-built Bambu plate missing .3mf (`{}`) or .step (`{}`)",
                        report.output_3mf.display(),
                        report.output_step.display()
                    ),
                });
            }
            report.clone()
        }
    };

    let detected_slicer = match &request.slicer_discovery {
        BambuSlicerDiscovery::AutoDetect => detect_bambu_studio_cli(),
        BambuSlicerDiscovery::Explicit(path) => {
            validate_clean_path(path, "slicer_discovery")?;
            if is_executable_file(path) {
                Some(path.clone())
            } else {
                None
            }
        }
        BambuSlicerDiscovery::ForceAbsent => None,
    };

    let (slicer_available, slicer_binary, sliced_3mf_path, sliced_3mf_sha256) =
        if let Some(bin) = detected_slicer {
            let dest_sliced = derive_sliced_3mf_path(&request.output_dir, &plate_report.output_3mf);
            let (sliced_path, sliced_sha) = run_bambu_studio_slicer(
                &bin,
                &request.repo_root,
                &plate_report.output_3mf,
                &dest_sliced,
                request.slicer_timeout,
            )?;
            (true, Some(bin), Some(sliced_path), Some(sliced_sha))
        } else {
            (false, None, None, None)
        };

    let printability = PrintabilityReport {
        schema_version: 1,
        target: request.target_name.clone(),
        revision: request.revision.clone(),
        passed: true,
        blender_audit,
        plate: plate_report,
        slicer_available,
        slicer_binary: slicer_binary.clone(),
        sliced_3mf_path: sliced_3mf_path.clone(),
        sliced_3mf_sha256,
    };
    let mut printability_bytes =
        serde_json::to_vec_pretty(&printability).map_err(|source| FabPackError::Serialization {
            context: "serialize printability-report.json",
            source,
        })?;
    printability_bytes.push(b'\n');
    let printability_report_path = atomic_write_private(
        &request.output_dir,
        PRINTABILITY_REPORT_FILENAME,
        &printability_bytes,
    )?;

    let (manifest_path, manifest) = write_release_manifest(
        &request.output_dir,
        BundleKind::BambuLabPrint,
        &request.target_name,
        &request.revision,
        request.release_mode,
        gate_eval.snapshot.clone(),
        false,
    )?;

    Ok(BambuBundleReport {
        output_dir: request.output_dir.clone(),
        release_mode: request.release_mode,
        gate_snapshot: gate_eval.snapshot,
        printability_report_path,
        printability,
        slicer_available,
        slicer_binary,
        sliced_3mf_path,
        manifest_path,
        manifest,
    })
}

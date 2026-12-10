//! Isolated headless `uv --offline` process orchestration for `mcad_bridge.py` and `bambu_3mf.py`.

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use owo_cad_fs::{CadFsError, ProcessSpec, run_isolated_process};
use serde::Deserialize;
use serde::de::DeserializeOwned;

use crate::error::{McadBridgeError, McadBridgeResult};
use crate::types::{
    BambuPlateReport, BambuPlateRequest, BrepClashReport, BrepClashRequest, BuildMcadReport,
    BuildMcadRequest, BuildMcadScriptReport, BuildMcadScriptRequest, InspectStepRequest,
    StepInspectReport, StepToGlbReport, StepToGlbRequest,
};

/// Default wall-clock timeout for headless OpenCASCADE / `build123d` bridge calls (5 minutes).
pub const DEFAULT_BRIDGE_TIMEOUT: Duration = Duration::from_secs(300);
/// Default maximum stdout/stderr bytes captured from a Python bridge invocation (`4 MiB`).
pub const DEFAULT_BRIDGE_MAX_OUTPUT_BYTES: usize = 4 * 1024 * 1024;
/// Default Homebrew library search path required for `cairosvg` on Apple Silicon macOS.
pub const DEFAULT_HOMEBREW_DYLD_PATH: &str = "/opt/homebrew/lib";
/// Minimal deterministic `PATH` allowlist passed to isolated `uv` subprocesses.
pub const DEFAULT_ALLOWLIST_PATH: &str =
    "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin";
/// Minimum allowed build-plate edge and inter-part spacing margin in millimeters.
pub const MIN_PLATE_MARGIN_MM: f64 = 4.0;
/// Minimum valid Bambu Lab AMS extruder slot index.
pub const MIN_AMS_EXTRUDER_SLOT: u8 = 1;
/// Maximum valid Bambu Lab AMS extruder slot index.
pub const MAX_AMS_EXTRUDER_SLOT: u8 = 4;

/// Legacy relative path from repository root to the `hardware/` uv project directory.
const LEGACY_HARDWARE_SUBDIR: &str = "hardware";
/// Canonical relative path from workspace root to the stateless Python MCAD bridge script.
const MCAD_BRIDGE_SCRIPT_RELPATH: &str = "python/mcad_bridge.py";
/// Legacy `owo-hardware` relative path to the stateless Python MCAD bridge script.
const LEGACY_MCAD_BRIDGE_SCRIPT_RELPATH: &str = "hardware/cad-mcp/python/mcad_bridge.py";
/// Canonical relative path from workspace root to the zero-GUI Bambu Lab `.3mf` packager script.
const BAMBU_3MF_SCRIPT_RELPATH: &str = "python/bambu_3mf.py";
/// Legacy `owo-hardware` relative path to the zero-GUI Bambu Lab `.3mf` packager script.
const LEGACY_BAMBU_3MF_SCRIPT_RELPATH: &str = "hardware/cad-mcp/python/bambu_3mf.py";

/// Configuration for invoking the offline `build123d` / OpenCASCADE Python bridges via `owo-cad-fs`.
#[derive(Debug, Clone)]
pub struct McadBridgeConfig {
    /// Workspace root containing `pyproject.toml` + `python/` (or legacy `hardware/`).
    pub repo_root: PathBuf,
    /// Path to the `uv` executable (or test stub executable).
    pub uv_executable: PathBuf,
    /// Optional explicit `uv --directory` project directory (defaults to `<repo_root>` when
    /// `pyproject.toml` is present, falling back to `<repo_root>/hardware`).
    pub uv_project_dir: Option<PathBuf>,
    /// Optional explicit path to `mcad_bridge.py` (defaults to `<repo_root>/python/mcad_bridge.py`,
    /// falling back to `<repo_root>/hardware/cad-mcp/python/mcad_bridge.py`).
    pub mcad_bridge_script: Option<PathBuf>,
    /// Optional explicit path to `bambu_3mf.py` (defaults to `<repo_root>/python/bambu_3mf.py`,
    /// falling back to `<repo_root>/hardware/cad-mcp/python/bambu_3mf.py`).
    pub bambu_3mf_script: Option<PathBuf>,
    /// Wall-clock timeout enforced via `owo_cad_fs::run_isolated_process`.
    pub timeout: Duration,
    /// Maximum stdout and stderr bytes captured per invocation.
    pub max_output_bytes: usize,
    /// Explicit `DYLD_FALLBACK_LIBRARY_PATH` value injected into the cleared child environment.
    pub dyld_fallback_library_path: OsString,
    /// Optional `HOME` directory forwarded to the child allowlist so `uv` locates its offline cache.
    pub home_dir: Option<PathBuf>,
    /// Optional explicit `UV_CACHE_DIR` forwarded to the child allowlist.
    pub uv_cache_dir: Option<PathBuf>,
    /// Additional explicit environment variables appended to the allowlist after `env_clear()`.
    pub extra_env: Vec<(OsString, OsString)>,
}

impl McadBridgeConfig {
    /// Creates a new configuration with explicit `repo_root` and `uv_executable` and safe defaults.
    pub fn new(repo_root: impl Into<PathBuf>, uv_executable: impl Into<PathBuf>) -> Self {
        Self {
            repo_root: repo_root.into(),
            uv_executable: uv_executable.into(),
            uv_project_dir: None,
            mcad_bridge_script: None,
            bambu_3mf_script: None,
            timeout: DEFAULT_BRIDGE_TIMEOUT,
            max_output_bytes: DEFAULT_BRIDGE_MAX_OUTPUT_BYTES,
            dyld_fallback_library_path: OsString::from(DEFAULT_HOMEBREW_DYLD_PATH),
            home_dir: std::env::var_os("HOME").map(PathBuf::from),
            uv_cache_dir: std::env::var_os("UV_CACHE_DIR").map(PathBuf::from),
            extra_env: Vec::new(),
        }
    }

    /// Creates a configuration for `repo_root`, locating the local `uv` binary automatically.
    pub fn for_repo_root(repo_root: impl Into<PathBuf>) -> McadBridgeResult<Self> {
        let uv_executable = discover_uv_executable()?;
        Ok(Self::new(repo_root, uv_executable))
    }

    /// Returns a copy of this configuration with a custom subprocess timeout.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Returns a copy of this configuration with an explicit `uv --directory` path.
    pub fn with_uv_project_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.uv_project_dir = Some(dir.into());
        self
    }

    /// Returns a copy of this configuration with an explicit `mcad_bridge.py` script path.
    pub fn with_mcad_bridge_script(mut self, path: impl Into<PathBuf>) -> Self {
        self.mcad_bridge_script = Some(path.into());
        self
    }

    /// Returns a copy of this configuration with an explicit `bambu_3mf.py` script path.
    pub fn with_bambu_3mf_script(mut self, path: impl Into<PathBuf>) -> Self {
        self.bambu_3mf_script = Some(path.into());
        self
    }

    /// Resolves the `uv --directory` project directory beneath `canonical_root`.
    fn resolve_uv_project_dir(&self, canonical_root: &Path) -> McadBridgeResult<PathBuf> {
        if let Some(explicit) = &self.uv_project_dir {
            let resolved = if explicit.is_absolute() {
                explicit.clone()
            } else {
                canonical_root.join(explicit)
            };
            if !resolved.is_dir() {
                return Err(McadBridgeError::InvalidRequest {
                    reason: format!(
                        "uv project directory does not exist: {}",
                        resolved.display()
                    ),
                });
            }
            return Ok(resolved);
        }
        if canonical_root.join("pyproject.toml").is_file() {
            return Ok(canonical_root.to_path_buf());
        }
        let legacy_dir = canonical_root.join(LEGACY_HARDWARE_SUBDIR);
        if legacy_dir.is_dir() {
            return Ok(legacy_dir);
        }
        Err(McadBridgeError::InvalidRequest {
            reason: format!(
                "uv project directory not found under `{}` (expected pyproject.toml or `{LEGACY_HARDWARE_SUBDIR}/`)",
                canonical_root.display()
            ),
        })
    }

    /// Resolves a bridge Python script path beneath `canonical_root`, checking explicit overrides,
    /// canonical `python/<script>`, and legacy `hardware/cad-mcp/python/<script>`.
    fn resolve_bridge_script(
        &self,
        canonical_root: &Path,
        script_relpath: &str,
    ) -> McadBridgeResult<PathBuf> {
        let explicit = match script_relpath {
            MCAD_BRIDGE_SCRIPT_RELPATH => self.mcad_bridge_script.as_ref(),
            BAMBU_3MF_SCRIPT_RELPATH => self.bambu_3mf_script.as_ref(),
            _ => None,
        };
        if let Some(override_path) = explicit {
            let resolved = if override_path.is_absolute() {
                override_path.clone()
            } else {
                canonical_root.join(override_path)
            };
            if !resolved.is_file() {
                return Err(McadBridgeError::InvalidRequest {
                    reason: format!("bridge script does not exist: {}", resolved.display()),
                });
            }
            return Ok(resolved);
        }
        let primary = canonical_root.join(script_relpath);
        if primary.is_file() {
            return Ok(primary);
        }
        let legacy_rel = match script_relpath {
            MCAD_BRIDGE_SCRIPT_RELPATH => Some(LEGACY_MCAD_BRIDGE_SCRIPT_RELPATH),
            BAMBU_3MF_SCRIPT_RELPATH => Some(LEGACY_BAMBU_3MF_SCRIPT_RELPATH),
            _ => None,
        };
        if let Some(legacy_rel) = legacy_rel {
            let legacy = canonical_root.join(legacy_rel);
            if legacy.is_file() {
                return Ok(legacy);
            }
        }
        Err(McadBridgeError::InvalidRequest {
            reason: format!("bridge script does not exist: {}", primary.display()),
        })
    }

    /// Builds the exact [`ProcessSpec`] for running `script_relpath` with `script_args` offline.
    pub(crate) fn build_process_spec(
        &self,
        script_relpath: &str,
        script_args: Vec<OsString>,
    ) -> McadBridgeResult<ProcessSpec> {
        if self.repo_root.as_os_str().is_empty() {
            return Err(McadBridgeError::InvalidRequest {
                reason: "repo_root must not be empty".to_owned(),
            });
        }
        // Canonicalize repo_root before passing --directory so uv's internal chdir
        // never turns a relative repo_root into a broken double-prefixed script path.
        let canonical_root =
            self.repo_root
                .canonicalize()
                .map_err(|err| McadBridgeError::InvalidRequest {
                    reason: format!(
                        "repo_root `{}` cannot be resolved: {err}",
                        self.repo_root.display()
                    ),
                })?;
        let uv_project_dir = self.resolve_uv_project_dir(&canonical_root)?;
        let script_path = self.resolve_bridge_script(&canonical_root, script_relpath)?;

        let mut args: Vec<OsString> = vec![
            OsString::from("run"),
            OsString::from("--directory"),
            uv_project_dir.into_os_string(),
            OsString::from("--offline"),
            OsString::from("python"),
            script_path.into_os_string(),
        ];
        args.extend(script_args);

        let mut env_allowlist: Vec<(OsString, OsString)> = vec![
            (
                OsString::from("PATH"),
                OsString::from(DEFAULT_ALLOWLIST_PATH),
            ),
            (
                OsString::from("DYLD_FALLBACK_LIBRARY_PATH"),
                self.dyld_fallback_library_path.clone(),
            ),
            (OsString::from("PYTHONNOUSERSITE"), OsString::from("1")),
            (
                OsString::from("PYTHONDONTWRITEBYTECODE"),
                OsString::from("1"),
            ),
            (OsString::from("UV_OFFLINE"), OsString::from("1")),
            (OsString::from("UV_NO_SYNC"), OsString::from("1")),
        ];
        if let Some(home_dir) = &self.home_dir {
            env_allowlist.push((OsString::from("HOME"), home_dir.clone().into_os_string()));
        }
        if let Some(uv_cache_dir) = &self.uv_cache_dir {
            env_allowlist.push((
                OsString::from("UV_CACHE_DIR"),
                uv_cache_dir.clone().into_os_string(),
            ));
        }
        env_allowlist.extend(self.extra_env.iter().cloned());

        let mut spec = ProcessSpec::new(self.uv_executable.clone(), self.timeout);
        spec.args = args;
        spec.working_dir = Some(canonical_root);
        spec.env_allowlist = env_allowlist;
        spec.max_stdout_bytes = self.max_output_bytes;
        spec.max_stderr_bytes = self.max_output_bytes;
        Ok(spec)
    }
}

/// Envelope header checked on every JSON response emitted by `mcad_bridge.py` and `bambu_3mf.py`.
#[derive(Debug, Deserialize)]
struct BridgeEnvelope {
    /// Indicates whether the bridge operation succeeded (`true`) or failed (`false`).
    ok: bool,
    /// Machine-readable error code when `ok == false`.
    error_code: Option<String>,
    /// Plain-English error message when `ok == false`.
    message: Option<String>,
}

/// Locates `uv` from an explicit `UV_BIN` override (fail-closed) or standard Apple Silicon paths.
fn discover_uv_executable() -> McadBridgeResult<PathBuf> {
    discover_uv_with_override(std::env::var_os("UV_BIN"))
}

/// Resolves `uv`, failing closed when `explicit_uv_bin` is provided but invalid (`PROG-075`).
fn discover_uv_with_override(explicit_uv_bin: Option<OsString>) -> McadBridgeResult<PathBuf> {
    if let Some(explicit) = explicit_uv_bin {
        if explicit.is_empty() {
            return Err(McadBridgeError::InvalidRequest {
                reason: "UV_BIN is set but empty".to_owned(),
            });
        }
        let candidate = PathBuf::from(&explicit);
        if candidate.is_file() {
            return Ok(candidate);
        }
        return Err(McadBridgeError::InvalidRequest {
            reason: format!(
                "UV_BIN points to a missing or non-regular file: {}",
                candidate.display()
            ),
        });
    }

    let mut candidates: Vec<PathBuf> = vec![
        PathBuf::from("/opt/homebrew/bin/uv"),
        PathBuf::from("/usr/local/bin/uv"),
    ];
    if let Some(home) = std::env::var_os("HOME") {
        let home_path = PathBuf::from(home);
        candidates.push(home_path.join(".local/bin/uv"));
        candidates.push(home_path.join(".cargo/bin/uv"));
    }
    if let Some(path_env) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_env) {
            candidates.push(dir.join("uv"));
        }
    }

    candidates
        .into_iter()
        .find(|candidate| candidate.is_file())
        .ok_or_else(|| McadBridgeError::InvalidRequest {
            reason: "could not locate `uv` binary (set UV_BIN or install uv in /opt/homebrew/bin)"
                .to_owned(),
        })
}

/// Formats `--flag=<value>` as a single `OsString` so values starting with `-` cannot inject flags.
fn format_flag_arg(flag: &str, value: &OsStr) -> OsString {
    let mut arg = OsString::from(flag);
    arg.push(OsStr::new("="));
    arg.push(value);
    arg
}

/// Validates path hygiene (non-empty, no NUL/control bytes, no `..`) and resolves relative paths
/// against caller CWD so `uv run --directory hardware` never misinterprets caller paths.
fn resolve_and_validate_path(
    path: &Path,
    field_name: &str,
    is_output: bool,
) -> McadBridgeResult<PathBuf> {
    let raw_bytes = path.as_os_str().as_bytes();
    if raw_bytes.is_empty() {
        return Err(McadBridgeError::InvalidRequest {
            reason: format!("{field_name} must not be empty"),
        });
    }
    if raw_bytes.contains(&0) || raw_bytes.iter().any(|&b| b.is_ascii_control()) {
        return Err(McadBridgeError::InvalidRequest {
            reason: format!("{field_name} must not contain NUL or control characters"),
        });
    }
    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(McadBridgeError::InvalidRequest {
            reason: format!("{field_name} must not contain `..` traversal components"),
        });
    }

    let resolved = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|err| McadBridgeError::InvalidRequest {
                reason: format!("failed to read current working directory for {field_name}: {err}"),
            })?
            .join(path)
    };

    if is_output {
        if resolved == Path::new("/tmp")
            || resolved.starts_with(Path::new("/tmp"))
            || resolved == Path::new("/private/tmp")
            || resolved.starts_with(Path::new("/private/tmp"))
        {
            return Err(McadBridgeError::InvalidRequest {
                reason: format!(
                    "{field_name} must not target forbidden shared system temp directory `{}`",
                    resolved.display()
                ),
            });
        }
        if let Ok(meta) = std::fs::symlink_metadata(&resolved)
            && meta.file_type().is_symlink()
        {
            return Err(McadBridgeError::InvalidRequest {
                reason: format!(
                    "{field_name} must not target a symbolic link: {}",
                    resolved.display()
                ),
            });
        }
    }

    Ok(resolved)
}

/// Validates a caller-supplied text argument contains no ASCII control characters (`0x00..0x1f`).
fn validate_plain_text(value: &str, field_name: &str) -> McadBridgeResult<()> {
    if value.chars().any(char::is_control) {
        return Err(McadBridgeError::InvalidRequest {
            reason: format!("{field_name} must not contain control characters"),
        });
    }
    Ok(())
}

/// Executes `script_relpath` inside `owo_cad_fs::run_isolated_process` and decodes its JSON payload.
fn invoke_python_bridge<T: DeserializeOwned>(
    config: &McadBridgeConfig,
    script_relpath: &str,
    script_args: Vec<OsString>,
) -> McadBridgeResult<T> {
    let spec = config.build_process_spec(script_relpath, script_args)?;
    let output = match run_isolated_process(&spec) {
        Ok(out) => out,
        Err(CadFsError::ProcessTimedOut { timeout_ms, .. }) => {
            return Err(McadBridgeError::TimedOut { timeout_ms });
        }
        Err(err) => return Err(McadBridgeError::Fs(err)),
    };

    let raw_stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let trimmed_stdout = raw_stdout.trim();

    if trimmed_stdout.is_empty() {
        if output.success() {
            return Err(McadBridgeError::InvalidResponse {
                reason: "bridge exited 0 with empty stdout".to_owned(),
                raw_stdout,
                stderr,
            });
        }
        return Err(McadBridgeError::ProcessFailed {
            exit_code: output.exit_code,
            signal: output.signal,
            stderr,
        });
    }

    let envelope: BridgeEnvelope = serde_json::from_str(trimmed_stdout).map_err(|parse_err| {
        if !output.success() {
            McadBridgeError::ProcessFailed {
                exit_code: output.exit_code,
                signal: output.signal,
                stderr: if stderr.is_empty() {
                    format!("stdout={trimmed_stdout}; parse_err={parse_err}")
                } else {
                    stderr.clone()
                },
            }
        } else {
            McadBridgeError::InvalidResponse {
                reason: format!("failed to parse JSON envelope: {parse_err}"),
                raw_stdout: raw_stdout.clone(),
                stderr: stderr.clone(),
            }
        }
    })?;

    if !envelope.ok {
        return Err(McadBridgeError::BridgeError {
            error_code: envelope
                .error_code
                .unwrap_or_else(|| "UNKNOWN_BRIDGE_ERROR".to_owned()),
            message: envelope
                .message
                .unwrap_or_else(|| "bridge returned ok=false without a message".to_owned()),
            exit_code: output.exit_code,
            stderr,
        });
    }

    if !output.success() {
        return Err(McadBridgeError::ProcessFailed {
            exit_code: output.exit_code,
            signal: output.signal,
            stderr,
        });
    }

    serde_json::from_str(trimmed_stdout).map_err(|parse_err| McadBridgeError::InvalidResponse {
        reason: format!("failed to deserialize bridge response payload: {parse_err}"),
        raw_stdout,
        stderr,
    })
}

/// Builds OwO Terminal V3 or OwO Pad 2x1 MCAD artifacts headlessly into `request.output_dir`.
pub fn build_mcad(
    config: &McadBridgeConfig,
    request: &BuildMcadRequest,
) -> McadBridgeResult<BuildMcadReport> {
    let output_dir = resolve_and_validate_path(&request.output_dir, "output_dir", true)?;

    let mut args: Vec<OsString> = vec![
        OsString::from("build"),
        format_flag_arg("--target", OsStr::new(request.target.as_cli_arg())),
        format_flag_arg("--output-dir", output_dir.as_os_str()),
    ];
    if request.offline {
        args.push(OsString::from("--offline"));
    }

    invoke_python_bridge(config, MCAD_BRIDGE_SCRIPT_RELPATH, args)
}

/// Runs a generic validated `build123d` Python script headlessly into `request.output_dir`.
pub fn build_mcad_script(
    config: &McadBridgeConfig,
    request: &BuildMcadScriptRequest,
) -> McadBridgeResult<BuildMcadScriptReport> {
    let script_path = resolve_and_validate_path(&request.script_path, "script_path", false)?;
    let ext_ok = script_path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("py"));
    if !ext_ok {
        return Err(McadBridgeError::InvalidRequest {
            reason: format!(
                "script_path `{}` must have `.py` extension",
                script_path.display()
            ),
        });
    }
    let output_dir = resolve_and_validate_path(&request.output_dir, "output_dir", true)?;

    for (idx, arg) in request.script_args.iter().enumerate() {
        validate_plain_text(arg, &format!("script_args[{idx}]"))?;
        if arg == "--output-dir" || arg.starts_with("--output-dir=") {
            return Err(McadBridgeError::InvalidRequest {
                reason: format!("script_args[{idx}] must not override managed --output-dir flag"),
            });
        }
    }

    let mut args: Vec<OsString> = vec![
        OsString::from("build-script"),
        format_flag_arg("--script", script_path.as_os_str()),
        format_flag_arg("--output-dir", output_dir.as_os_str()),
    ];
    if !request.script_args.is_empty() {
        args.push(OsString::from("--"));
        for arg in &request.script_args {
            args.push(OsString::from(arg));
        }
    }

    invoke_python_bridge(config, MCAD_BRIDGE_SCRIPT_RELPATH, args)
}

/// Inspects a STEP file via OpenCASCADE (`build123d.import_step`) and returns solid/bbox metrics.
pub fn inspect_step(
    config: &McadBridgeConfig,
    request: &InspectStepRequest,
) -> McadBridgeResult<StepInspectReport> {
    let step_path = resolve_and_validate_path(&request.step_path, "step_path", false)?;

    let args: Vec<OsString> = vec![
        OsString::from("inspect"),
        format_flag_arg("--step", step_path.as_os_str()),
    ];

    invoke_python_bridge(config, MCAD_BRIDGE_SCRIPT_RELPATH, args)
}

/// Runs pairwise OpenCASCADE B-Rep `.intersect()` clash verification across two or more STEP files.
pub fn check_brep_clash(
    config: &McadBridgeConfig,
    request: &BrepClashRequest,
) -> McadBridgeResult<BrepClashReport> {
    if request.step_paths.len() < 2 {
        return Err(McadBridgeError::InvalidRequest {
            reason: "check_brep_clash requires at least 2 STEP files".to_owned(),
        });
    }
    if let Some(tolerance) = request.tolerance_mm3
        && (!tolerance.is_finite() || tolerance < 0.0)
    {
        return Err(McadBridgeError::InvalidRequest {
            reason: format!("tolerance_mm3 must be finite and >= 0.0, got {tolerance}"),
        });
    }

    let mut resolved_steps = Vec::with_capacity(request.step_paths.len());
    for step_path in &request.step_paths {
        resolved_steps.push(resolve_and_validate_path(
            step_path,
            "step_paths entry",
            false,
        )?);
    }

    let mut args: Vec<OsString> = vec![OsString::from("clash"), OsString::from("--steps")];
    args.extend(resolved_steps.into_iter().map(PathBuf::into_os_string));
    if let Some(tolerance) = request.tolerance_mm3 {
        args.push(format_flag_arg(
            "--tolerance-mm3",
            OsStr::new(&tolerance.to_string()),
        ));
    }

    invoke_python_bridge(config, MCAD_BRIDGE_SCRIPT_RELPATH, args)
}

/// Converts a millimeter STEP file to a meter-scaled binary glTF 2.0 (`.glb`) 100% offline.
pub fn convert_step_to_glb(
    config: &McadBridgeConfig,
    request: &StepToGlbRequest,
) -> McadBridgeResult<StepToGlbReport> {
    let step_path = resolve_and_validate_path(&request.step_path, "step_path", false)?;
    let output_glb = resolve_and_validate_path(&request.output_glb, "output_glb", true)?;
    if let Some(linear_deflection) = request.linear_deflection_mm
        && (!linear_deflection.is_finite() || linear_deflection <= 0.0)
    {
        return Err(McadBridgeError::InvalidRequest {
            reason: format!(
                "linear_deflection_mm must be finite and > 0.0, got {linear_deflection}"
            ),
        });
    }
    if let Some(angular_deflection) = request.angular_deflection_rad
        && (!angular_deflection.is_finite() || angular_deflection <= 0.0)
    {
        return Err(McadBridgeError::InvalidRequest {
            reason: format!(
                "angular_deflection_rad must be finite and > 0.0, got {angular_deflection}"
            ),
        });
    }

    let mut args: Vec<OsString> = vec![
        OsString::from("step-to-glb"),
        format_flag_arg("--step", step_path.as_os_str()),
        format_flag_arg("--output", output_glb.as_os_str()),
    ];
    if let Some(linear_deflection) = request.linear_deflection_mm {
        args.push(format_flag_arg(
            "--linear-deflection",
            OsStr::new(&linear_deflection.to_string()),
        ));
    }
    if let Some(angular_deflection) = request.angular_deflection_rad {
        args.push(format_flag_arg(
            "--angular-deflection",
            OsStr::new(&angular_deflection.to_string()),
        ));
    }

    invoke_python_bridge(config, MCAD_BRIDGE_SCRIPT_RELPATH, args)
}

/// Packs STEP solids (or a preset) into a zero-GUI Tier 1 + Tier 2 Bambu Lab `.3mf` + paired `.step`.
pub fn build_bambu_3mf_plate(
    config: &McadBridgeConfig,
    request: &BambuPlateRequest,
) -> McadBridgeResult<BambuPlateReport> {
    let output_3mf = resolve_and_validate_path(&request.output_3mf, "output_3mf", true)?;
    if request.preset.is_none() && request.parts.is_empty() {
        return Err(McadBridgeError::InvalidRequest {
            reason: "build_bambu_3mf_plate requires either a preset or at least one part"
                .to_owned(),
        });
    }
    if let Some(margin) = request.margin_mm
        && (!margin.is_finite() || margin < MIN_PLATE_MARGIN_MM)
    {
        return Err(McadBridgeError::InvalidRequest {
            reason: format!(
                "margin_mm must be finite and >= {MIN_PLATE_MARGIN_MM:.1}, got {margin}"
            ),
        });
    }

    let mut args: Vec<OsString> = Vec::new();
    if let Some(preset) = request.preset {
        args.push(format_flag_arg("--preset", OsStr::new(preset.as_cli_arg())));
    }

    for part in &request.parts {
        let part_step = resolve_and_validate_path(&part.step_path, "part.step_path", false)?;
        if part.name.trim().is_empty() || part.name.contains(':') {
            return Err(McadBridgeError::InvalidRequest {
                reason: format!("invalid Bambu plate part name: {:?}", part.name),
            });
        }
        validate_plain_text(&part.name, "part.name")?;
        if !(MIN_AMS_EXTRUDER_SLOT..=MAX_AMS_EXTRUDER_SLOT).contains(&part.extruder) {
            return Err(McadBridgeError::InvalidRequest {
                reason: format!(
                    "AMS extruder slot for '{}' must be in {}..={}, got {}",
                    part.name, MIN_AMS_EXTRUDER_SLOT, MAX_AMS_EXTRUDER_SLOT, part.extruder
                ),
            });
        }
        let mut part_value = OsString::new();
        part_value.push(part_step.as_os_str());
        part_value.push(OsStr::new(":name="));
        part_value.push(OsStr::new(&part.name));
        part_value.push(OsStr::new(":extruder="));
        part_value.push(OsStr::new(&part.extruder.to_string()));
        args.push(format_flag_arg("--part", part_value.as_os_str()));
    }

    args.push(format_flag_arg(
        "--bed",
        OsStr::new(request.bed.as_cli_arg()),
    ));
    if let Some(margin) = request.margin_mm {
        args.push(format_flag_arg(
            "--margin-mm",
            OsStr::new(&margin.to_string()),
        ));
    }
    if let Some(plate_name) = &request.plate_name {
        validate_plain_text(plate_name, "plate_name")?;
        args.push(format_flag_arg("--plate-name", OsStr::new(plate_name)));
    }
    args.push(format_flag_arg("--output-3mf", output_3mf.as_os_str()));
    if let Some(output_step) = &request.output_step {
        let resolved_step = resolve_and_validate_path(output_step, "output_step", true)?;
        args.push(format_flag_arg("--output-step", resolved_step.as_os_str()));
    }

    invoke_python_bridge(config, BAMBU_3MF_SCRIPT_RELPATH, args)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{BambuBedPreset, BambuPlatePart};

    fn repo_root_from_manifest() -> McadBridgeResult<PathBuf> {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()
            .map_err(|err| McadBridgeError::InvalidRequest {
                reason: format!("failed to canonicalize repo root from CARGO_MANIFEST_DIR: {err}"),
            })
    }

    #[test]
    fn process_spec_enforces_offline_flag_and_homebrew_dyld_allowlist() -> McadBridgeResult<()> {
        let ws = repo_root_from_manifest()?;
        let staging = owo_cad_fs::resolve_staging_root(&ws)?;
        let staged = owo_cad_fs::StagedTempDir::create(&staging, "mcad-spec-test-")?;
        let py_dir = owo_cad_fs::ensure_private_dir(&staged.path().join("python"))?;
        owo_cad_fs::atomic_write_private(
            staged.path(),
            "pyproject.toml",
            b"[project]\nname='u'\n",
        )?;
        owo_cad_fs::atomic_write_private(&py_dir, "mcad_bridge.py", b"# stub\n")?;

        let config = McadBridgeConfig::new(staged.path(), "/usr/bin/true");
        let spec = config
            .build_process_spec(MCAD_BRIDGE_SCRIPT_RELPATH, vec![OsString::from("inspect")])?;

        assert!(spec.args.contains(&OsString::from("--offline")));
        assert!(spec.args.contains(&OsString::from("--directory")));
        assert!(spec.env_allowlist.iter().any(|(k, v)| {
            k == OsStr::new("DYLD_FALLBACK_LIBRARY_PATH")
                && v == OsStr::new(DEFAULT_HOMEBREW_DYLD_PATH)
        }));
        assert!(
            spec.env_allowlist
                .iter()
                .any(|(k, v)| k == OsStr::new("UV_OFFLINE") && v == OsStr::new("1"))
        );
        Ok(())
    }

    #[test]
    fn discover_uv_fails_closed_when_explicit_override_missing() {
        let missing = discover_uv_with_override(Some(OsString::from("/nonexistent/missing-uv")));
        assert!(matches!(
            missing,
            Err(McadBridgeError::InvalidRequest { .. })
        ));

        let empty = discover_uv_with_override(Some(OsString::new()));
        assert!(matches!(empty, Err(McadBridgeError::InvalidRequest { .. })));
    }

    #[test]
    fn preflight_validation_rejects_invalid_requests_and_forbidden_paths() -> McadBridgeResult<()> {
        let root = repo_root_from_manifest()?;
        let config = McadBridgeConfig::new(&root, "/nonexistent/uv");

        let clash_err = check_brep_clash(
            &config,
            &BrepClashRequest {
                step_paths: vec![PathBuf::from("only_one.step")],
                tolerance_mm3: None,
            },
        );
        assert!(matches!(
            clash_err,
            Err(McadBridgeError::InvalidRequest { .. })
        ));

        let slot_zero_err = build_bambu_3mf_plate(
            &config,
            &BambuPlateRequest {
                preset: None,
                parts: vec![BambuPlatePart {
                    step_path: PathBuf::from("part.step"),
                    name: "ZeroSlot".to_owned(),
                    extruder: 0,
                }],
                bed: BambuBedPreset::Bed256x256,
                margin_mm: Some(4.0),
                plate_name: None,
                output_3mf: PathBuf::from("out.3mf"),
                output_step: None,
            },
        );
        assert!(matches!(
            slot_zero_err,
            Err(McadBridgeError::InvalidRequest { .. })
        ));

        let slot_five_err = build_bambu_3mf_plate(
            &config,
            &BambuPlateRequest {
                preset: None,
                parts: vec![BambuPlatePart {
                    step_path: PathBuf::from("part.step"),
                    name: "BadSlot".to_owned(),
                    extruder: 5,
                }],
                bed: BambuBedPreset::Bed256x256,
                margin_mm: Some(4.0),
                plate_name: None,
                output_3mf: PathBuf::from("out.3mf"),
                output_step: None,
            },
        );
        assert!(matches!(
            slot_five_err,
            Err(McadBridgeError::InvalidRequest { .. })
        ));

        let margin_err = build_bambu_3mf_plate(
            &config,
            &BambuPlateRequest {
                preset: Some(crate::types::BambuPlatePreset::Gate1CouponPlate),
                parts: Vec::new(),
                bed: BambuBedPreset::Bed256x256,
                margin_mm: Some(2.0),
                plate_name: None,
                output_3mf: PathBuf::from("out.3mf"),
                output_step: None,
            },
        );
        assert!(matches!(
            margin_err,
            Err(McadBridgeError::InvalidRequest { .. })
        ));

        let glb_err = convert_step_to_glb(
            &config,
            &StepToGlbRequest {
                step_path: PathBuf::from("in.step"),
                output_glb: PathBuf::from("out.glb"),
                linear_deflection_mm: Some(0.0),
                angular_deflection_rad: None,
            },
        );
        assert!(matches!(
            glb_err,
            Err(McadBridgeError::InvalidRequest { .. })
        ));

        let tmp_err = convert_step_to_glb(
            &config,
            &StepToGlbRequest {
                step_path: PathBuf::from("in.step"),
                output_glb: PathBuf::from("/tmp/forbidden.glb"),
                linear_deflection_mm: None,
                angular_deflection_rad: None,
            },
        );
        assert!(matches!(
            tmp_err,
            Err(McadBridgeError::InvalidRequest { .. })
        ));

        let nul_err = inspect_step(
            &config,
            &InspectStepRequest {
                step_path: PathBuf::from("bad\0.step"),
            },
        );
        assert!(matches!(
            nul_err,
            Err(McadBridgeError::InvalidRequest { .. })
        ));

        let traversal_err = inspect_step(
            &config,
            &InspectStepRequest {
                step_path: PathBuf::from("../escape.step"),
            },
        );
        assert!(matches!(
            traversal_err,
            Err(McadBridgeError::InvalidRequest { .. })
        ));
        Ok(())
    }
}

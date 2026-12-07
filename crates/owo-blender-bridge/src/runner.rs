//! Hardened batched one-shot headless Blender 5.2 LTS subprocess runner.

use std::ffi::OsString;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::Duration;

use owo_cad_fs::{
    CadFsError, DEFAULT_KILL_GRACE_PERIOD, DEFAULT_MAX_OUTPUT_BYTES, ProcessSpec, StagedTempDir,
    atomic_write_private, read_bounded_private, resolve_staging_root, run_isolated_process,
};

use crate::error::{BlenderBridgeError, BlenderBridgeResult};
use crate::resolve::{BlenderVersion, resolve_blender_binary, verify_blender_version};
use crate::schema::{BlenderJobReport, BlenderJobSpec, JOB_SCHEMA_VERSION, StagedJobManifest};

/// Canonical workspace-relative path to the unified batched headless Blender runner script.
pub const WORKSPACE_RUNNER_SCRIPT_RELPATH: &str = "blender/common/headless_runner.py";
/// Legacy `owo-hardware` relative path to the unified batched headless Blender runner script.
pub const DEFAULT_RUNNER_SCRIPT_RELPATH: &str = "hardware/blender/common/headless_runner.py";
/// Default wall-clock timeout for a batched headless Blender verification and render job.
pub const DEFAULT_JOB_TIMEOUT: Duration = Duration::from_secs(300);
/// Maximum size in bytes permitted when reading back `report.json` (`16 MiB`).
pub const MAX_REPORT_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum trailing UTF-8 bytes copied into [`BlenderBridgeError::ExecutionFailed::stderr_excerpt`].
const MAX_STDERR_EXCERPT_BYTES: usize = 2048;
/// Filename of the private `0o600` job manifest written into the `0o700` staging directory.
const STAGED_JOB_MANIFEST_FILENAME: &str = "job.json";
/// Filename of the private `0o600` report read back from the `0o700` staging directory.
const STAGED_REPORT_FILENAME: &str = "report.json";
/// Staging directory prefix passed to [`StagedTempDir::create`].
const STAGED_DIR_PREFIX: &str = "owo-blender";

/// Builds the exact hardened headless Blender 5.2 LTS CLI argument vector (zero arbitrary eval).
///
/// Blender 5.2.1 LTS uses single-dash `-noaudio` (passing `--noaudio` is rejected as an unknown
/// file path). Every flag enforces offline, factory-clean, non-interactive execution.
pub fn build_blender_cli_args(runner_script: &Path, job_manifest_path: &Path) -> Vec<OsString> {
    vec![
        OsString::from("--background"),
        OsString::from("--factory-startup"),
        OsString::from("--offline-mode"),
        OsString::from("--disable-autoexec"),
        OsString::from("-noaudio"),
        OsString::from("--python-exit-code"),
        OsString::from("1"),
        OsString::from("--disable-depsgraph-on-file-load"),
        OsString::from("--python"),
        runner_script.as_os_str().to_os_string(),
        OsString::from("--"),
        job_manifest_path.as_os_str().to_os_string(),
    ]
}

/// Configuration for [`BlenderBridge`].
#[derive(Debug, Clone)]
pub struct BlenderBridgeConfig {
    /// Repository or workspace root used for fallback staging root resolution.
    pub workspace_root: PathBuf,
    /// Path to `hardware/blender/common/headless_runner.py`.
    pub runner_script: PathBuf,
    /// Wall-clock timeout enforced on the headless Blender process group.
    pub timeout: Duration,
    /// Grace window between `SIGTERM` and `SIGKILL` when aborting a timed-out process group.
    pub kill_grace_period: Duration,
    /// Maximum stdout/stderr bytes captured per stream.
    pub max_output_bytes: usize,
}

impl BlenderBridgeConfig {
    /// Creates a [`BlenderBridgeConfig`] rooted at `workspace_root` with default runner script and timeout.
    ///
    /// Prefers `<workspace_root>/blender/common/headless_runner.py` when present, falling back to
    /// `<workspace_root>/hardware/blender/common/headless_runner.py`.
    pub fn for_workspace(workspace_root: impl Into<PathBuf>) -> Self {
        let root = workspace_root.into();
        let primary = root.join(WORKSPACE_RUNNER_SCRIPT_RELPATH);
        let runner_script = if primary.is_file() {
            primary
        } else {
            root.join(DEFAULT_RUNNER_SCRIPT_RELPATH)
        };
        Self {
            workspace_root: root,
            runner_script,
            timeout: DEFAULT_JOB_TIMEOUT,
            kill_grace_period: DEFAULT_KILL_GRACE_PERIOD,
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
        }
    }

    /// Returns a copy of this configuration with an explicit runner script path.
    pub fn with_runner_script(mut self, runner_script: impl Into<PathBuf>) -> Self {
        self.runner_script = runner_script.into();
        self
    }
}

/// Hardened read-only bridge invoking headless Blender 5.2 LTS via `owo-cad-fs` isolation primitives.
#[derive(Debug, Clone)]
pub struct BlenderBridge {
    /// Resolved Blender executable path.
    binary: PathBuf,
    /// Verified Blender version (when initialized via [`BlenderBridge::discover`]).
    version: Option<BlenderVersion>,
    /// Execution and staging configuration.
    config: BlenderBridgeConfig,
}

impl BlenderBridge {
    /// Discovers Blender (`OWO_BLENDER_BIN` -> macOS `.app` -> `PATH`), verifies version `>= 5.2`,
    /// and validates the configured runner script exists before returning a ready bridge.
    pub fn discover(config: BlenderBridgeConfig) -> BlenderBridgeResult<Self> {
        ensure_runner_script_exists(&config.runner_script)?;
        let binary = resolve_blender_binary()?;
        let version = verify_blender_version(&binary)?;
        Ok(Self {
            binary,
            version: Some(version),
            config,
        })
    }

    /// Constructs a bridge targeting an explicit executable without running `--version` (useful for
    /// deterministic subprocess isolation tests with mock executables).
    pub fn with_unchecked_binary(
        binary: impl Into<PathBuf>,
        config: BlenderBridgeConfig,
    ) -> BlenderBridgeResult<Self> {
        ensure_runner_script_exists(&config.runner_script)?;
        Ok(Self {
            binary: binary.into(),
            version: None,
            config,
        })
    }

    /// Returns the resolved Blender executable path.
    pub fn binary(&self) -> &Path {
        &self.binary
    }

    /// Returns the verified Blender version, if discovery checked `--version`.
    pub fn version(&self) -> Option<&BlenderVersion> {
        self.version.as_ref()
    }

    /// Runs `spec` in ONE batched headless Blender invocation inside a `0o700` RAII staging
    /// directory with an atomic `0o600` job manifest, `env_clear()` + allowlist, and process-group
    /// timeout enforcement, returning the parsed [`BlenderJobReport`].
    pub fn run_job(&self, spec: &BlenderJobSpec) -> BlenderBridgeResult<BlenderJobReport> {
        spec.validate()?;
        ensure_runner_script_exists(&self.config.runner_script)?;

        let staging_root = resolve_staging_root(&self.config.workspace_root)?;
        let staged_dir = StagedTempDir::create(&staging_root, STAGED_DIR_PREFIX)?;
        let report_path = staged_dir.path().join(STAGED_REPORT_FILENAME);

        let manifest = StagedJobManifest {
            schema_version: JOB_SCHEMA_VERSION,
            report_path: report_path.clone(),
            spec,
        };
        let manifest_bytes = serde_json::to_vec_pretty(&manifest).map_err(|source| {
            BlenderBridgeError::Serialization {
                context: "job manifest serialization",
                source,
            }
        })?;
        let job_manifest_path = atomic_write_private(
            staged_dir.path(),
            STAGED_JOB_MANIFEST_FILENAME,
            &manifest_bytes,
        )?;

        let mut process_spec = ProcessSpec::new(&self.binary, self.config.timeout);
        process_spec.args = build_blender_cli_args(&self.config.runner_script, &job_manifest_path);
        process_spec.working_dir = Some(self.config.workspace_root.clone());
        process_spec.kill_grace_period = self.config.kill_grace_period;
        process_spec.max_stdout_bytes = self.config.max_output_bytes;
        process_spec.max_stderr_bytes = self.config.max_output_bytes;
        process_spec.env_allowlist = build_blender_env_allowlist(staged_dir.path());

        let output = run_isolated_process(&process_spec)?;
        if !output.success() {
            let excerpt = extract_diagnostic_excerpt(&output.stderr, &output.stdout);
            return Err(BlenderBridgeError::ExecutionFailed {
                exit_code: output.exit_code,
                signal: output.signal,
                stderr_excerpt: excerpt,
            });
        }

        // Open directly via `read_bounded_private` (O_NOFOLLOW + fstat) so symlinks/FIFOs never mask as MissingReport.
        let report_bytes = match read_bounded_private(
            staged_dir.path(),
            Path::new(STAGED_REPORT_FILENAME),
            MAX_REPORT_BYTES,
        ) {
            Ok(bytes) => bytes,
            Err(CadFsError::Io { source, .. }) if source.kind() == ErrorKind::NotFound => {
                return Err(BlenderBridgeError::MissingReport { path: report_path });
            }
            Err(err) => return Err(BlenderBridgeError::Staging(err)),
        };

        let report =
            serde_json::from_slice::<BlenderJobReport>(&report_bytes).map_err(|source| {
                BlenderBridgeError::Serialization {
                    context: "report deserialization",
                    source,
                }
            })?;
        if report.schema_version != JOB_SCHEMA_VERSION {
            return Err(BlenderBridgeError::UnsupportedReportSchema {
                found: report.schema_version,
                expected: JOB_SCHEMA_VERSION,
            });
        }
        Ok(report)
    }
}

/// Validates that `runner_script` exists as a regular file before staging or spawning.
fn ensure_runner_script_exists(runner_script: &Path) -> BlenderBridgeResult<()> {
    if !runner_script.is_file() {
        return Err(BlenderBridgeError::MissingRunnerScript {
            path: runner_script.to_path_buf(),
        });
    }
    Ok(())
}

/// Builds the minimal allowlisted environment passed to headless Blender after `env_clear()`.
fn build_blender_env_allowlist(staged_dir: &Path) -> Vec<(OsString, OsString)> {
    vec![
        (OsString::from("PATH"), OsString::from("/usr/bin:/bin")),
        (
            OsString::from("HOME"),
            staged_dir.as_os_str().to_os_string(),
        ),
        (
            OsString::from("TMPDIR"),
            staged_dir.as_os_str().to_os_string(),
        ),
        (
            OsString::from("OWO_BLENDER_TMPDIR"),
            staged_dir.as_os_str().to_os_string(),
        ),
        (OsString::from("LANG"), OsString::from("C.UTF-8")),
        (OsString::from("LC_ALL"), OsString::from("C.UTF-8")),
    ]
}

/// Returns a bounded trailing UTF-8 diagnostic excerpt prioritizing non-whitespace stderr over
/// stdout so Blender Python tracebacks at the end of stderr are preserved.
pub(crate) fn extract_diagnostic_excerpt(stderr: &[u8], stdout: &[u8]) -> String {
    let stderr_has_text = stderr.iter().any(|b| !b.is_ascii_whitespace());
    let source = if stderr_has_text { stderr } else { stdout };
    // saturating_sub - keep the trailing MAX_STDERR_EXCERPT_BYTES when output exceeds the cap.
    let start = source.len().saturating_sub(MAX_STDERR_EXCERPT_BYTES);
    String::from_utf8_lossy(&source[start..]).trim().to_owned()
}

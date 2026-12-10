//! Serialized headless `kicad-cli` 10.x discovery, version verification, and isolated subprocess runner.

use std::ffi::OsString;
use std::fs::{self, File, Permissions};
use std::io::{ErrorKind, Read};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use owo_cad_fs::{
    CadFsError, DEFAULT_KILL_GRACE_PERIOD, DEFAULT_MAX_OUTPUT_BYTES, PRIVATE_FILE_MODE,
    ProcessOutput, ProcessSpec, StagedTempDir, atomic_write_private, read_bounded_private,
    resolve_staging_root, run_isolated_process, validate_safe_subpath,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::error::{KicadCompilerError, KicadCompilerResult};

/// Environment variable overriding the `kicad-cli` executable path with highest precedence.
pub const ENV_OWO_KICAD_CLI: &str = "OWO_KICAD_CLI";
/// Standard macOS application bundle path for `kicad-cli`.
pub const DEFAULT_MACOS_KICAD_CLI: &str = "/Applications/KiCad/KiCad.app/Contents/MacOS/kicad-cli";
/// Executable name searched on `PATH` as the lowest-priority fallback.
pub const KICAD_CLI_PATH_NAME: &str = "kicad-cli";
/// Required KiCad major version per `ADR-0014` and `ADR-0015`.
pub const REQUIRED_KICAD_MAJOR: u32 = 10;
/// Wall-clock timeout for invoking `kicad-cli version`.
pub const VERSION_CHECK_TIMEOUT: Duration = Duration::from_secs(15);
/// Default wall-clock timeout for headless `kicad-cli` operations.
pub const DEFAULT_COMMAND_TIMEOUT: Duration = Duration::from_secs(120);
/// Default maximum bytes permitted when reading back `-o <staged_file>` JSON/CSV/text reports (`32 MiB`).
pub const DEFAULT_MAX_REPORT_BYTES: u64 = 32 * 1024 * 1024;
/// Default maximum bytes permitted when reading back 3D STEP/GLB/render/PDF binary artifacts (`256 MiB`).
pub const DEFAULT_MAX_ARTIFACT_BYTES: u64 = 256 * 1024 * 1024;
/// Maximum trailing UTF-8 bytes copied into [`KicadCompilerError::CommandFailed::stderr_excerpt`].
const MAX_STDERR_EXCERPT_BYTES: usize = 2048;
/// Bitmask verifying at least one POSIX execute permission bit is set on a candidate binary.
const EXECUTABLE_BIT_MASK: u32 = 0o111;
/// Bitmask detecting forbidden group- or world-writable directory permissions (`----w--w-`).
const FORBIDDEN_GROUP_WORLD_WRITE_MASK: u32 = 0o022;
/// Forbidden macOS shared system temp roots (`ADR-0002` / `ADR-0015`).
const FORBIDDEN_SYSTEM_TEMP_ROOTS: [&str; 2] = ["/tmp", "/private/tmp"];

/// Process-wide mutex serializing EVERY `kicad-cli` invocation so parallel requests never collide
/// on KiCad preferences or lock files.
static KICAD_CLI_MUTEX: Mutex<()> = Mutex::new(());

/// Parsed semantic version reported by `kicad-cli version`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KicadVersion {
    /// Major version component (must equal `10`).
    pub major: u32,
    /// Minor version component.
    pub minor: u32,
    /// Patch version component.
    pub patch: u32,
    /// Raw trimmed version line reported by `kicad-cli version`.
    pub raw: String,
}

/// Configuration for [`KicadRunner`].
#[derive(Debug, Clone)]
pub struct KicadRunnerConfig {
    /// Repository or workspace root used for fallback staging root resolution.
    pub workspace_root: PathBuf,
    /// Wall-clock timeout enforced on every `kicad-cli` process group.
    pub timeout: Duration,
    /// Grace window between `SIGTERM` and `SIGKILL` when aborting a timed-out process group.
    pub kill_grace_period: Duration,
    /// Maximum stdout bytes captured per invocation.
    pub max_stdout_bytes: usize,
    /// Maximum stderr bytes captured per invocation.
    pub max_stderr_bytes: usize,
    /// Maximum bytes allowed when reading `-o <staged_file>` JSON/CSV/text reports.
    pub max_report_bytes: u64,
    /// Maximum bytes allowed when reading binary 3D STEP/GLB/render/PDF artifacts.
    pub max_artifact_bytes: u64,
}

impl KicadRunnerConfig {
    /// Creates a [`KicadRunnerConfig`] rooted at `workspace_root` with hardened default caps.
    pub fn for_workspace(workspace_root: impl Into<PathBuf>) -> Self {
        Self {
            workspace_root: workspace_root.into(),
            timeout: DEFAULT_COMMAND_TIMEOUT,
            kill_grace_period: DEFAULT_KILL_GRACE_PERIOD,
            max_stdout_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            max_stderr_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            max_report_bytes: DEFAULT_MAX_REPORT_BYTES,
            max_artifact_bytes: DEFAULT_MAX_ARTIFACT_BYTES,
        }
    }
}

/// Serialized headless `kicad-cli` runner enforcing a process-wide mutex and isolated staging.
#[derive(Debug, Clone)]
pub struct KicadRunner {
    /// Resolved `kicad-cli` executable path.
    binary: PathBuf,
    /// Verified `10.x` version when constructed via [`KicadRunner::discover`].
    version: Option<KicadVersion>,
    /// Execution and staging configuration.
    config: KicadRunnerConfig,
}

/// Resolves `kicad-cli` using strict precedence:
/// `OWO_KICAD_CLI` -> `/Applications/KiCad/KiCad.app/Contents/MacOS/kicad-cli` -> `kicad-cli` on `PATH`.
pub fn resolve_kicad_cli() -> KicadCompilerResult<PathBuf> {
    resolve_kicad_cli_with_seams(|key| std::env::var_os(key), is_executable_file)
}

/// Resolves `kicad-cli` using injectable environment and executable-check seams for deterministic tests.
pub fn resolve_kicad_cli_with_seams<E, F>(
    mut get_env: E,
    mut check_executable: F,
) -> KicadCompilerResult<PathBuf>
where
    E: FnMut(&str) -> Option<OsString>,
    F: FnMut(&Path) -> bool,
{
    let mut searched = Vec::new();

    if let Some(override_value) = get_env(ENV_OWO_KICAD_CLI) {
        let trimmed = override_value.to_string_lossy().trim().to_owned();
        if !trimmed.is_empty() {
            let candidate = PathBuf::from(&trimmed);
            searched.push(format!("{ENV_OWO_KICAD_CLI}={}", candidate.display()));
            if check_executable(&candidate) {
                return Ok(candidate);
            }
            // Fail closed when an explicit override is configured but invalid (`PROG-075`).
            return Err(KicadCompilerError::BinaryNotFound {
                searched_locations: searched,
            });
        }
    }

    let macos_default = PathBuf::from(DEFAULT_MACOS_KICAD_CLI);
    searched.push(macos_default.display().to_string());
    if check_executable(&macos_default) {
        return Ok(macos_default);
    }

    if let Some(path_var) = get_env("PATH") {
        for dir in std::env::split_paths(&path_var) {
            if dir.as_os_str().is_empty() {
                continue;
            }
            let candidate = dir.join(KICAD_CLI_PATH_NAME);
            if check_executable(&candidate) {
                return Ok(candidate);
            }
        }
        searched.push(format!("PATH:{KICAD_CLI_PATH_NAME}"));
    } else {
        searched.push(format!("PATH(unset):{KICAD_CLI_PATH_NAME}"));
    }

    Err(KicadCompilerError::BinaryNotFound {
        searched_locations: searched,
    })
}

/// Parses `kicad-cli version` stdout (e.g., `10.0.8` or `10.1.0-rc1`) and enforces major version `10.x`.
pub fn parse_kicad_version(stdout: &str) -> KicadCompilerResult<KicadVersion> {
    let first_line = stdout
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or("");
    let unsupported = || KicadCompilerError::UnsupportedVersion {
        found: first_line.to_owned(),
        required_major: REQUIRED_KICAD_MAJOR,
    };

    let token = first_line
        .split_whitespace()
        .next()
        .ok_or_else(unsupported)?;
    let core_version = token
        .split(['-', '+'])
        .next()
        .filter(|segment| !segment.is_empty())
        .ok_or_else(unsupported)?;

    let mut parts = core_version.split('.');
    let major = parts
        .next()
        .and_then(|s| s.parse::<u32>().ok())
        .ok_or_else(unsupported)?;
    let minor = parts
        .next()
        .and_then(|s| s.parse::<u32>().ok())
        .ok_or_else(unsupported)?;
    let patch = match parts.next() {
        Some(raw_patch) => raw_patch.parse::<u32>().map_err(|_| unsupported())?,
        None => 0,
    };
    if parts.next().is_some() {
        return Err(unsupported());
    }

    if major != REQUIRED_KICAD_MAJOR {
        return Err(unsupported());
    }

    Ok(KicadVersion {
        major,
        minor,
        patch,
        raw: first_line.to_owned(),
    })
}

/// Executes `<binary> version` serialized under the process-wide mutex with isolated staged `HOME`
/// and verifies major version `10.x`.
pub fn verify_kicad_version(
    binary: &Path,
    workspace_root: &Path,
) -> KicadCompilerResult<KicadVersion> {
    let staging_root = resolve_staging_root(workspace_root)?;
    let env_stage = StagedTempDir::create(&staging_root, "kicad-ver")?;
    let mut spec = ProcessSpec::new(binary, VERSION_CHECK_TIMEOUT);
    spec.args = vec![OsString::from("version")];
    spec.env_allowlist = build_kicad_env_allowlist(env_stage.path());

    let output = run_serialized_spec("version", &spec, &[0])?;
    let stdout_text = String::from_utf8_lossy(&output.stdout);
    parse_kicad_version(&stdout_text)
}

/// Executes `spec` while holding the process-wide [`KICAD_CLI_MUTEX`], enforcing `allowed_exit_codes`
/// and mapping failures to [`KicadCompilerError::CommandFailed`] (`RULE-027`).
fn run_serialized_spec(
    operation: &'static str,
    spec: &ProcessSpec,
    allowed_exit_codes: &[i32],
) -> KicadCompilerResult<ProcessOutput> {
    let output = {
        let _lock = KICAD_CLI_MUTEX
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        run_isolated_process(spec)?
    };

    let exit_allowed = output.signal.is_none()
        && output
            .exit_code
            .is_some_and(|code| allowed_exit_codes.contains(&code));
    if !exit_allowed {
        return Err(KicadCompilerError::CommandFailed {
            operation,
            exit_code: output.exit_code,
            signal: output.signal,
            stderr_excerpt: extract_diagnostic_excerpt(&output.stderr, &output.stdout),
        });
    }

    Ok(output)
}

impl KicadRunner {
    /// Discovers `kicad-cli`, verifies `10.x` major version via `kicad-cli version`, and returns a ready runner.
    pub fn discover(config: KicadRunnerConfig) -> KicadCompilerResult<Self> {
        let binary = resolve_kicad_cli()?;
        let version = verify_kicad_version(&binary, &config.workspace_root)?;
        Ok(Self {
            binary,
            version: Some(version),
            config,
        })
    }

    /// Constructs a runner targeting an explicit executable without running `version` (for mock tests).
    pub fn with_unchecked_binary(
        binary: impl Into<PathBuf>,
        config: KicadRunnerConfig,
    ) -> KicadCompilerResult<Self> {
        let binary_path = binary.into();
        if binary_path.as_os_str().is_empty() {
            return Err(KicadCompilerError::InvalidInput {
                reason: "kicad-cli binary path must not be empty".to_owned(),
            });
        }
        Ok(Self {
            binary: binary_path,
            version: None,
            config,
        })
    }

    /// Returns the resolved executable path.
    pub fn binary(&self) -> &Path {
        &self.binary
    }

    /// Returns the verified `10.x` KiCad version when initialized via [`KicadRunner::discover`].
    pub fn version(&self) -> Option<&KicadVersion> {
        self.version.as_ref()
    }

    /// Returns the active runner configuration.
    pub fn config(&self) -> &KicadRunnerConfig {
        &self.config
    }

    /// Runs `kicad-cli` serialized under the process-wide mutex with isolated `HOME`/`TMPDIR`,
    /// `env_clear()`, and process-group timeout enforcement, validating exit status against `allowed_exit_codes`.
    pub fn run_serialized(
        &self,
        operation: &'static str,
        args: &[OsString],
        working_dir: Option<&Path>,
        allowed_exit_codes: &[i32],
    ) -> KicadCompilerResult<ProcessOutput> {
        let env_stage = self.create_staged_dir("kicad-env")?;
        let mut spec = ProcessSpec::new(&self.binary, self.config.timeout);
        spec.args = args.to_vec();
        spec.working_dir = working_dir.map(Path::to_path_buf);
        spec.kill_grace_period = self.config.kill_grace_period;
        spec.max_stdout_bytes = self.config.max_stdout_bytes;
        spec.max_stderr_bytes = self.config.max_stderr_bytes;
        spec.env_allowlist = build_kicad_env_allowlist(env_stage.path());

        run_serialized_spec(operation, &spec, allowed_exit_codes)
    }

    /// Creates a `0o700` RAII staged temporary directory under the resolved `owo-cad-fs` staging root.
    pub fn create_staged_dir(&self, prefix: &str) -> KicadCompilerResult<StagedTempDir> {
        let staging_root = resolve_staging_root(&self.config.workspace_root)?;
        Ok(StagedTempDir::create(&staging_root, prefix)?)
    }

    /// Reads a non-empty text/JSON output artifact written by `kicad-cli` inside `staged_dir` under
    /// `max_report_bytes`.
    pub fn read_staged_output_bytes(
        &self,
        staged_dir: &Path,
        filename: &Path,
        operation: &'static str,
    ) -> KicadCompilerResult<Vec<u8>> {
        self.read_staged_output_bytes_with_limit(
            staged_dir,
            filename,
            operation,
            self.config.max_report_bytes,
        )
    }

    /// Reads a non-empty output artifact written by `kicad-cli` inside private directory
    /// `staged_dir` with directory-privacy verification, symlink rejection, `0o600` tightening,
    /// `owo_cad_fs::read_bounded_private`, and zero-byte rejection.
    pub(crate) fn read_staged_output_bytes_with_limit(
        &self,
        staged_dir: &Path,
        filename: &Path,
        operation: &'static str,
        max_bytes: u64,
    ) -> KicadCompilerResult<Vec<u8>> {
        verify_private_staging_parent(staged_dir)?;
        let target_path = validate_safe_subpath(staged_dir, filename)?;
        let meta = match fs::symlink_metadata(&target_path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return Err(KicadCompilerError::MissingOutputArtifact {
                    operation,
                    expected: target_path,
                });
            }
            Err(source) => {
                return Err(KicadCompilerError::Io {
                    context: "inspect staged kicad-cli output artifact",
                    source,
                });
            }
        };
        if meta.file_type().is_symlink() {
            return Err(KicadCompilerError::CadFs(CadFsError::SymlinkRejected {
                path: target_path,
            }));
        }
        if !meta.file_type().is_file() {
            return Err(KicadCompilerError::InvalidInput {
                reason: format!(
                    "expected regular file for kicad-cli `{operation}` output at `{}`",
                    target_path.display()
                ),
            });
        }
        // `kicad-cli` creates `-o` files under the default process umask (e.g., `0o644`). Tighten
        // to `0o600` inside our verified private staging directory before `read_bounded_private`.
        fs::set_permissions(&target_path, Permissions::from_mode(PRIVATE_FILE_MODE)).map_err(
            |source| KicadCompilerError::Io {
                context: "tighten staged kicad-cli output permissions to 0600",
                source,
            },
        )?;

        let bytes = read_bounded_private(staged_dir, filename, max_bytes)?;
        if bytes.is_empty() {
            return Err(KicadCompilerError::MissingOutputArtifact {
                operation,
                expected: target_path,
            });
        }
        Ok(bytes)
    }

    /// Reads and deserializes structured JSON written to `-o <staged_file>` inside `staged_dir`.
    pub fn read_staged_json<T: DeserializeOwned>(
        &self,
        staged_dir: &Path,
        filename: &Path,
        operation: &'static str,
    ) -> KicadCompilerResult<T> {
        let bytes = self.read_staged_output_bytes(staged_dir, filename, operation)?;
        serde_json::from_slice(&bytes)
            .map_err(|source| KicadCompilerError::InvalidOutputJson { operation, source })
    }

    /// Atomically commits `bytes` to `target_path` directly through `owo_cad_fs::atomic_write_private`
    /// so `/tmp` and `/private/tmp` destinations are rejected before any directory creation occurs.
    pub(crate) fn commit_output_file(
        &self,
        target_path: &Path,
        bytes: &[u8],
    ) -> KicadCompilerResult<PathBuf> {
        let (parent, filename) = split_target_output_path(target_path)?;
        reject_forbidden_system_temp_dir(parent)?;
        Ok(atomic_write_private(parent, filename, bytes)?)
    }
}

/// Validates that `target_path` has a non-empty parent directory and leaf filename, and rejects
/// `/tmp` / `/private/tmp` destinations before any subprocess or mkdir side effects (`PROG-064`).
pub(crate) fn split_target_output_path(target_path: &Path) -> KicadCompilerResult<(&Path, &Path)> {
    let parent = target_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| KicadCompilerError::InvalidInput {
            reason: format!(
                "output path `{}` must include a parent directory",
                target_path.display()
            ),
        })?;
    let filename = target_path
        .file_name()
        .ok_or_else(|| KicadCompilerError::InvalidInput {
            reason: format!(
                "output path `{}` must end in a filename",
                target_path.display()
            ),
        })?;
    reject_forbidden_system_temp_dir(parent)?;
    Ok((parent, Path::new(filename)))
}

/// Rejects paths equal to or descending from `/tmp` or `/private/tmp` (both lexically and via
/// nearest existing canonical ancestor) before creating any directories (`ADR-0002` / `ADR-0015`).
pub(crate) fn reject_forbidden_system_temp_dir(path: &Path) -> KicadCompilerResult<()> {
    for forbidden in FORBIDDEN_SYSTEM_TEMP_ROOTS {
        if path.starts_with(Path::new(forbidden)) {
            return Err(KicadCompilerError::CadFs(CadFsError::ForbiddenTempRoot {
                path: path.to_path_buf(),
                reason: "shared system temp directories (/tmp, /private/tmp) are forbidden",
            }));
        }
    }

    let mut probe = Some(path.to_path_buf());
    while let Some(current) = probe {
        match fs::symlink_metadata(&current) {
            Ok(meta) => match fs::canonicalize(&current) {
                Ok(canonical) => {
                    for forbidden in FORBIDDEN_SYSTEM_TEMP_ROOTS {
                        if canonical.starts_with(Path::new(forbidden)) {
                            return Err(KicadCompilerError::CadFs(CadFsError::ForbiddenTempRoot {
                                path: path.to_path_buf(),
                                reason: "shared system temp directories (/tmp, /private/tmp) are forbidden",
                            }));
                        }
                    }
                    return Ok(());
                }
                Err(err) if err.kind() == ErrorKind::NotFound && meta.file_type().is_symlink() => {
                    return Err(KicadCompilerError::CadFs(CadFsError::SymlinkRejected {
                        path: current,
                    }));
                }
                Err(source) => {
                    return Err(KicadCompilerError::Io {
                        context: "canonicalize output destination ancestor",
                        source,
                    });
                }
            },
            Err(err) if err.kind() == ErrorKind::NotFound => {
                probe = current
                    .parent()
                    .filter(|parent| !parent.as_os_str().is_empty())
                    .map(Path::to_path_buf);
            }
            Err(source) => {
                return Err(KicadCompilerError::Io {
                    context: "inspect output destination ancestor",
                    source,
                });
            }
        }
    }

    Ok(())
}

/// Verifies that `staged_dir` is a non-symlink directory not writable by group or other before
/// modifying file modes inside it.
fn verify_private_staging_parent(staged_dir: &Path) -> KicadCompilerResult<()> {
    let meta = fs::symlink_metadata(staged_dir).map_err(|source| KicadCompilerError::Io {
        context: "inspect staging directory metadata",
        source,
    })?;
    if meta.file_type().is_symlink() {
        return Err(KicadCompilerError::CadFs(CadFsError::SymlinkRejected {
            path: staged_dir.to_path_buf(),
        }));
    }
    if !meta.file_type().is_dir() {
        return Err(KicadCompilerError::InvalidInput {
            reason: format!(
                "staging directory `{}` is not a directory",
                staged_dir.display()
            ),
        });
    }
    let mode = meta.mode() & 0o7777;
    if (mode & FORBIDDEN_GROUP_WORLD_WRITE_MASK) != 0 {
        return Err(KicadCompilerError::CadFs(CadFsError::InsecurePermissions {
            path: staged_dir.to_path_buf(),
            mode,
        }));
    }
    Ok(())
}

/// Reads a regular non-symlink file at `path` enforcing a hard `max_bytes` ceiling (`ADR-0015`).
pub(crate) fn read_bounded_regular_file(
    path: &Path,
    max_bytes: u64,
    context: &'static str,
) -> KicadCompilerResult<Vec<u8>> {
    let meta =
        fs::symlink_metadata(path).map_err(|source| KicadCompilerError::Io { context, source })?;
    if meta.file_type().is_symlink() {
        return Err(KicadCompilerError::CadFs(CadFsError::SymlinkRejected {
            path: path.to_path_buf(),
        }));
    }
    if !meta.file_type().is_file() {
        return Err(KicadCompilerError::InvalidInput {
            reason: format!("expected regular file at `{}`", path.display()),
        });
    }
    if meta.len() > max_bytes {
        return Err(KicadCompilerError::CadFs(CadFsError::PayloadTooLarge {
            actual_bytes: meta.len(),
            max_bytes,
        }));
    }

    let file = File::open(path).map_err(|source| KicadCompilerError::Io { context, source })?;
    let mut bytes = Vec::new();
    // saturating_add - read one byte beyond `max_bytes` to detect concurrent growth without overflow.
    let limit = max_bytes.saturating_add(1);
    file.take(limit)
        .read_to_end(&mut bytes)
        .map_err(|source| KicadCompilerError::Io { context, source })?;
    if (bytes.len() as u64) > max_bytes {
        return Err(KicadCompilerError::CadFs(CadFsError::PayloadTooLarge {
            actual_bytes: bytes.len() as u64,
            max_bytes,
        }));
    }
    Ok(bytes)
}

pub(crate) use owo_cad_fs::sha256_bytes as compute_sha256;

/// Builds the minimal allowlisted environment passed to `kicad-cli` after `env_clear()`.
///
/// Setting `HOME`, `TMPDIR`, `XDG_CONFIG_HOME`, and `XDG_CACHE_HOME` to a per-invocation `0o700`
/// staged directory satisfies macOS `kicad-cli 10.0.8` (which exits `255` without `HOME`) while
/// preventing preferences/lock-file writes into the user's real home directory.
fn build_kicad_env_allowlist(staged_env_dir: &Path) -> Vec<(OsString, OsString)> {
    let dir = staged_env_dir.as_os_str().to_os_string();
    vec![
        (OsString::from("PATH"), OsString::from("/usr/bin:/bin")),
        (OsString::from("HOME"), dir.clone()),
        (OsString::from("TMPDIR"), dir.clone()),
        (OsString::from("XDG_CONFIG_HOME"), dir.clone()),
        (OsString::from("XDG_CACHE_HOME"), dir),
        (OsString::from("LANG"), OsString::from("C.UTF-8")),
        (OsString::from("LC_ALL"), OsString::from("C.UTF-8")),
    ]
}

/// Returns a bounded trailing UTF-8 diagnostic excerpt prioritizing non-whitespace stderr over stdout.
pub(crate) fn extract_diagnostic_excerpt(stderr: &[u8], stdout: &[u8]) -> String {
    let stderr_has_text = stderr.iter().any(|b| !b.is_ascii_whitespace());
    let source = if stderr_has_text { stderr } else { stdout };
    // saturating_sub - retain the trailing MAX_STDERR_EXCERPT_BYTES when output exceeds the cap.
    let start = source.len().saturating_sub(MAX_STDERR_EXCERPT_BYTES);
    String::from_utf8_lossy(&source[start..]).trim().to_owned()
}

/// Returns `true` if `path` exists as a regular file with at least one POSIX execute bit set.
fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    meta.is_file() && (meta.permissions().mode() & EXECUTABLE_BIT_MASK) != 0
}

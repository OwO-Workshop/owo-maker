//! Blender 5.2+ binary discovery and version verification.

use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use owo_cad_fs::{ProcessSpec, run_isolated_process};

use crate::error::{BlenderBridgeError, BlenderBridgeResult};
use crate::runner::extract_diagnostic_excerpt;

/// Environment variable overriding the Blender executable path with highest priority.
pub const ENV_OWO_BLENDER_BIN: &str = "OWO_BLENDER_BIN";
/// Standard macOS application bundle path for Blender.
pub const DEFAULT_MACOS_BLENDER_BIN: &str = "/Applications/Blender.app/Contents/MacOS/Blender";
/// Executable name searched on `PATH` as the lowest-priority fallback.
pub const BLENDER_PATH_NAME: &str = "blender";
/// Minimum supported Blender major version per `ADR-0014` and `ADR-0015`.
pub const MIN_BLENDER_MAJOR: u32 = 5;
/// Minimum supported Blender minor version per `ADR-0014` and `ADR-0015`.
pub const MIN_BLENDER_MINOR: u32 = 2;
/// Wall-clock timeout for invoking `Blender --version`.
pub const VERSION_CHECK_TIMEOUT: Duration = Duration::from_secs(10);
/// Bitmask verifying at least one POSIX execute permission bit is set on a candidate binary.
const EXECUTABLE_BIT_MASK: u32 = 0o111;

/// Parsed semantic version reported by `Blender --version`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlenderVersion {
    /// Major version component (e.g., `5` in `5.2.1`).
    pub major: u32,
    /// Minor version component (e.g., `2` in `5.2.1`).
    pub minor: u32,
    /// Patch version component (e.g., `1` in `5.2.1`, or `0` if omitted).
    pub patch: u32,
    /// First trimmed line reported by `Blender --version`.
    pub raw: String,
}

impl BlenderVersion {
    /// Returns `true` when this version meets or exceeds `5.2`.
    pub fn is_supported(&self) -> bool {
        (self.major, self.minor) >= (MIN_BLENDER_MAJOR, MIN_BLENDER_MINOR)
    }
}

/// Resolves the Blender executable using strict precedence:
/// `OWO_BLENDER_BIN` -> `/Applications/Blender.app/Contents/MacOS/Blender` -> `blender` on `PATH`.
pub fn resolve_blender_binary() -> BlenderBridgeResult<PathBuf> {
    resolve_blender_binary_with_seams(|key| std::env::var_os(key), is_executable_file)
}

/// Resolves the Blender executable using injectable environment and file-check seams for unit tests.
pub fn resolve_blender_binary_with_seams<E, F>(
    mut get_env: E,
    mut check_executable: F,
) -> BlenderBridgeResult<PathBuf>
where
    E: FnMut(&str) -> Option<OsString>,
    F: FnMut(&Path) -> bool,
{
    let mut searched = Vec::new();

    if let Some(override_val) = get_env(ENV_OWO_BLENDER_BIN) {
        let trimmed = override_val.to_string_lossy().trim().to_owned();
        if !trimmed.is_empty() {
            let candidate = PathBuf::from(&trimmed);
            searched.push(format!("{ENV_OWO_BLENDER_BIN}={}", candidate.display()));
            if check_executable(&candidate) {
                return Ok(candidate);
            }
            // Fail closed when an explicit override is configured but invalid (`PROG-075`).
            return Err(BlenderBridgeError::BlenderNotFound {
                searched_locations: searched,
            });
        }
    }

    let macos_default = PathBuf::from(DEFAULT_MACOS_BLENDER_BIN);
    searched.push(macos_default.display().to_string());
    if check_executable(&macos_default) {
        return Ok(macos_default);
    }

    if let Some(path_var) = get_env("PATH") {
        for dir in std::env::split_paths(&path_var) {
            if dir.as_os_str().is_empty() {
                continue;
            }
            let candidate = dir.join(BLENDER_PATH_NAME);
            if check_executable(&candidate) {
                return Ok(candidate);
            }
        }
        searched.push(format!("PATH:{BLENDER_PATH_NAME}"));
    } else {
        searched.push(format!("PATH(unset):{BLENDER_PATH_NAME}"));
    }

    Err(BlenderBridgeError::BlenderNotFound {
        searched_locations: searched,
    })
}

/// Parses `Blender <major>.<minor>[.<patch>]` from `Blender --version` output and enforces `>= 5.2`.
pub fn parse_blender_version(stdout: &str) -> BlenderBridgeResult<BlenderVersion> {
    let first_line = stdout
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or("");
    let unsupported = || BlenderBridgeError::UnsupportedBlenderVersion {
        found: first_line.to_owned(),
        minimum_major: MIN_BLENDER_MAJOR,
        minimum_minor: MIN_BLENDER_MINOR,
    };

    let version_token = first_line
        .strip_prefix("Blender ")
        .and_then(|rest| rest.split_whitespace().next())
        .ok_or_else(unsupported)?;

    let mut parts = version_token.split('.');
    let major = parts
        .next()
        .and_then(|segment| segment.parse::<u32>().ok())
        .ok_or_else(unsupported)?;
    let minor = parts
        .next()
        .and_then(|segment| segment.parse::<u32>().ok())
        .ok_or_else(unsupported)?;
    let patch = match parts.next() {
        Some(raw_patch) => raw_patch.parse::<u32>().map_err(|_| unsupported())?,
        None => 0,
    };
    if parts.next().is_some() {
        return Err(unsupported());
    }

    let parsed = BlenderVersion {
        major,
        minor,
        patch,
        raw: first_line.to_owned(),
    };
    if !parsed.is_supported() {
        return Err(unsupported());
    }
    Ok(parsed)
}

/// Executes `<binary> --version` in an isolated subprocess and verifies version `>= 5.2`.
pub fn verify_blender_version(binary: &Path) -> BlenderBridgeResult<BlenderVersion> {
    let mut spec = ProcessSpec::new(binary, VERSION_CHECK_TIMEOUT);
    spec.args = vec![OsString::from("--version")];
    spec.env_allowlist = vec![
        (OsString::from("PATH"), OsString::from("/usr/bin:/bin")),
        (OsString::from("LANG"), OsString::from("C.UTF-8")),
        (OsString::from("LC_ALL"), OsString::from("C.UTF-8")),
    ];

    let output = run_isolated_process(&spec)?;
    if !output.success() {
        return Err(BlenderBridgeError::ExecutionFailed {
            exit_code: output.exit_code,
            signal: output.signal,
            stderr_excerpt: extract_diagnostic_excerpt(&output.stderr, &output.stdout),
        });
    }

    let stdout_str = String::from_utf8_lossy(&output.stdout);
    parse_blender_version(&stdout_str)
}

/// Returns `true` if `path` exists as a regular file (following symlinks for installed launchers)
/// with at least one POSIX execute bit set.
pub(crate) fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    meta.is_file() && (meta.permissions().mode() & EXECUTABLE_BIT_MASK) != 0
}

//! Shared offline toolchain diagnostics (`owo-maker doctor` / `maker.doctor`),
//! including optional FreeCAD discovery.

use std::ffi::OsString;
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use owo_cad_fs::{ProcessSpec, run_isolated_process};
use serde::Serialize;
use serde_json::{Map, Value, json};

use crate::transport::validate_path_hygiene;

/// Canonical CLI binary name advertised in `owo-maker doctor` and `--version`.
pub const BINARY_NAME: &str = "owo-maker";

/// Environment variable overriding the optional FreeCAD executable path with highest priority.
pub const ENV_OWO_FREECAD_BIN: &str = "OWO_FREECAD_BIN";

/// Standard macOS application bundle CLI path for headless FreeCAD (`freecadcmd`).
pub const DEFAULT_MACOS_FREECAD_CMD: &str =
    "/Applications/FreeCAD.app/Contents/Resources/bin/freecadcmd";

/// Standard macOS application bundle binary path for FreeCAD.
pub const DEFAULT_MACOS_FREECAD_BIN: &str = "/Applications/FreeCAD.app/Contents/MacOS/FreeCAD";

/// Executable names searched on `PATH` as the lowest-priority fallback for optional FreeCAD.
pub const FREECAD_PATH_NAMES: [&str; 2] = ["freecadcmd", "freecad"];

/// Bounded wall-clock timeout for invoking `freecad --version`.
pub const FREECAD_PROBE_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum stdout/stderr bytes captured during the FreeCAD `--version` probe (`8 KiB`).
pub const FREECAD_PROBE_MAX_OUTPUT_BYTES: usize = 8 * 1024;

/// Bitmask verifying at least one POSIX execute permission bit is set on a candidate binary.
const EXECUTABLE_BIT_MASK: u32 = 0o111;

/// Structured offline health status for optional local FreeCAD installation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FreecadStatus {
    /// Whether an executable local FreeCAD binary was found and responded to `--version`.
    pub available: bool,
    /// FreeCAD is optional per `.owo-spec/products/owo-maker.md` §3.
    pub optional: bool,
    /// Resolved executable path when found.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// First non-empty line reported by `--version`, when available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Diagnostic reason when unavailable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl FreecadStatus {
    /// Returns an `absent` status for an optional FreeCAD install.
    #[must_use]
    pub fn absent(reason: impl Into<String>) -> Self {
        Self {
            available: false,
            optional: true,
            path: None,
            version: None,
            error: Some(reason.into()),
        }
    }
}

/// Resolves an optional local FreeCAD executable using strict precedence:
/// `OWO_FREECAD_BIN` -> `/Applications/FreeCAD.app/.../freecadcmd` -> `.../FreeCAD` -> `PATH`.
pub fn resolve_freecad_binary() -> Result<PathBuf, String> {
    resolve_freecad_binary_with_seams(|key| std::env::var_os(key), is_executable_file)
}

/// Resolves an optional FreeCAD executable using injectable environment and file-check seams.
pub fn resolve_freecad_binary_with_seams<E, F>(
    mut get_env: E,
    mut check_executable: F,
) -> Result<PathBuf, String>
where
    E: FnMut(&str) -> Option<OsString>,
    F: FnMut(&Path) -> bool,
{
    let mut searched = Vec::new();

    if let Some(override_val) = get_env(ENV_OWO_FREECAD_BIN) {
        let trimmed = override_val.to_string_lossy().trim().to_owned();
        if !trimmed.is_empty() {
            let candidate = PathBuf::from(&trimmed);
            validate_path_hygiene(&candidate, ENV_OWO_FREECAD_BIN).map_err(|e| e.to_string())?;
            if !candidate.is_absolute() {
                return Err(format!(
                    "configured {ENV_OWO_FREECAD_BIN} at `{}` must be an absolute path",
                    candidate.display()
                ));
            }
            if check_executable(&candidate) {
                return Ok(candidate);
            }
            return Err(format!(
                "configured {ENV_OWO_FREECAD_BIN} at `{}` is not an executable file",
                candidate.display()
            ));
        }
    }

    for default_bin in [DEFAULT_MACOS_FREECAD_CMD, DEFAULT_MACOS_FREECAD_BIN] {
        let candidate = PathBuf::from(default_bin);
        searched.push(default_bin.to_owned());
        if check_executable(&candidate) {
            return Ok(candidate);
        }
    }

    if let Some(path_var) = get_env("PATH") {
        for dir in std::env::split_paths(&path_var) {
            if !dir.is_absolute()
                || dir.starts_with(Path::new("/tmp"))
                || dir.starts_with(Path::new("/private/tmp"))
            {
                continue;
            }
            for name in FREECAD_PATH_NAMES {
                let candidate = dir.join(name);
                if check_executable(&candidate) {
                    return Ok(candidate);
                }
            }
        }
        searched.push("PATH:freecadcmd|freecad".to_owned());
    } else {
        searched.push("PATH(unset):freecadcmd|freecad".to_owned());
    }

    Err(format!(
        "optional FreeCAD not installed (searched: {})",
        searched.join(", ")
    ))
}

/// Probes optional local FreeCAD via an isolated direct-argv `--version` invocation.
#[must_use]
pub fn probe_freecad() -> FreecadStatus {
    let bin = match resolve_freecad_binary() {
        Ok(path) => path,
        Err(reason) => return FreecadStatus::absent(reason),
    };

    let mut spec = ProcessSpec::new(&bin, FREECAD_PROBE_TIMEOUT);
    spec.args = vec![OsString::from("--version")];
    spec.max_stdout_bytes = FREECAD_PROBE_MAX_OUTPUT_BYTES;
    spec.max_stderr_bytes = FREECAD_PROBE_MAX_OUTPUT_BYTES;

    let path_str = bin.display().to_string();
    match run_isolated_process(&spec) {
        Ok(out) if out.success() => {
            let stdout_text = String::from_utf8_lossy(&out.stdout);
            let stderr_text = String::from_utf8_lossy(&out.stderr);
            let version_line = stdout_text
                .lines()
                .chain(stderr_text.lines())
                .map(str::trim)
                .find(|line| !line.is_empty())
                .unwrap_or("FreeCAD (version output empty)")
                .to_owned();
            FreecadStatus {
                available: true,
                optional: true,
                path: Some(path_str),
                version: Some(version_line),
                error: None,
            }
        }
        Ok(out) => FreecadStatus {
            available: false,
            optional: true,
            path: Some(path_str),
            version: None,
            error: Some(format!("freecad --version exited with {:?}", out.exit_code)),
        },
        Err(err) => FreecadStatus {
            available: false,
            optional: true,
            path: Some(path_str),
            version: None,
            error: Some(err.to_string()),
        },
    }
}

/// Augments a `cad_status` JSON object with `owo-maker` identity, `local_only: true`,
/// and the optional `freecad` probe result.
#[must_use]
pub fn build_doctor_payload(mut cad_status: Value, freecad: &FreecadStatus) -> Value {
    let freecad_json = serde_json::to_value(freecad).unwrap_or_else(|_| {
        json!({
            "available": freecad.available,
            "optional": freecad.optional,
        })
    });

    if let Some(root) = cad_status.as_object_mut() {
        root.insert("binary".to_owned(), Value::String(BINARY_NAME.to_owned()));
        root.insert(
            "version".to_owned(),
            Value::String(env!("CARGO_PKG_VERSION").to_owned()),
        );
        root.insert("local_only".to_owned(), Value::Bool(true));

        let toolchains = root
            .entry("toolchains".to_owned())
            .or_insert_with(|| Value::Object(Map::new()));
        if let Some(tc_map) = toolchains.as_object_mut() {
            tc_map.insert("freecad".to_owned(), freecad_json);
        }
        cad_status
    } else {
        json!({
            "binary": BINARY_NAME,
            "version": env!("CARGO_PKG_VERSION"),
            "local_only": true,
            "cad_status": cad_status,
            "toolchains": {
                "freecad": freecad_json,
            },
        })
    }
}

/// Writes a concise human-readable `owo-maker doctor` report to `writer`.
pub fn write_human_doctor<W: Write>(writer: &mut W, payload: &Value) -> io::Result<()> {
    let binary = payload
        .get("binary")
        .and_then(Value::as_str)
        .unwrap_or(BINARY_NAME);
    let version = payload
        .get("version")
        .and_then(Value::as_str)
        .unwrap_or(env!("CARGO_PKG_VERSION"));
    let workspace = payload
        .get("workspace_root")
        .and_then(Value::as_str)
        .unwrap_or(".");
    let staging = payload
        .get("staging_root")
        .and_then(Value::as_str)
        .unwrap_or("(unavailable)");

    writeln!(writer, "{binary} v{version} (local-only / ADR-0014)")?;
    writeln!(writer, "workspace: {workspace}")?;
    writeln!(writer, "staging:   {staging}")?;

    if let Some(toolchains) = payload.get("toolchains").and_then(Value::as_object) {
        let ordered = [
            "mcad_uv",
            "build123d",
            "kicad_cli",
            "blender",
            "freecad",
            "cairosvg",
            "bambu_studio",
        ];
        for name in ordered {
            if let Some(info) = toolchains.get(name) {
                write_toolchain_line(writer, name, info)?;
            }
        }
        for (name, info) in toolchains {
            if !ordered.contains(&name.as_str()) {
                write_toolchain_line(writer, name, info)?;
            }
        }
    }
    writer.flush()
}

/// Formats a single toolchain status line for human-readable `doctor` output.
fn write_toolchain_line<W: Write>(writer: &mut W, name: &str, info: &Value) -> io::Result<()> {
    let available = info
        .get("available")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let optional = info
        .get("optional")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let detail = if available {
        info.get("version")
            .or_else(|| info.get("uv_version"))
            .or_else(|| info.get("path"))
    } else {
        info.get("error").or_else(|| info.get("path"))
    }
    .and_then(Value::as_str)
    .unwrap_or("absent");

    let status = if available {
        "OK"
    } else if optional {
        "OPT"
    } else {
        "ABSENT"
    };
    writeln!(writer, "  {name:<14} [{status:<6}] {detail}")
}

/// Returns `true` when `path` resolves to an existing regular file with at least one execute bit.
fn is_executable_file(path: &Path) -> bool {
    fs::metadata(path)
        .map(|meta| meta.is_file() && (meta.permissions().mode() & EXECUTABLE_BIT_MASK) != 0)
        .unwrap_or(false)
}

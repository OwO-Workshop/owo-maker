//! Production [`CadToolBackend`] wiring all 15 MCP tools across the 7 offline OwO Maker hardware crates.

use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use owo_blender_bridge::{resolve_blender_binary, verify_blender_version};
use owo_cad_fs::{ProcessSpec, StagedTempDir, resolve_staging_root, run_isolated_process};
use owo_fab_pack::{default_gates_path, detect_bambu_studio_cli, load_release_gates};
use owo_kicad_compiler::{resolve_kicad_cli, verify_kicad_version};
use owo_mcad_bridge::McadBridgeConfig;
use serde_json::{Value, json};

use crate::dispatch::{CadToolBackend, ToolDomainError};
use crate::manifest::{default_board_manifest_path, validate_manifest_relpath};
use crate::schema::find_tool_definition;
use crate::{SERVER_NAME, ServerConfig};

mod ecad;
mod mcad_fab;

use ecad::{
    handle_ecad_check_drc, handle_ecad_export, handle_ecad_inspect, handle_ecad_jobset,
    handle_ecad_route, handle_ecad_test_connections, load_board_manifest,
};
use mcad_fab::{
    handle_blender_render, handle_blender_verify, handle_fab_pack_bambu, handle_fab_pack_pcbway,
    handle_freecad_techdraw_export, handle_mcad_build, handle_mcad_inspect,
    handle_mcad_step_to_glb,
};

/// Maximum hierarchical schematic sheets loaded per board invocation (cycle/memory guard).
pub(super) const MAX_HIERARCHICAL_SHEETS: usize = 64;

/// Maximum regular source file size (`64 MiB`) read into memory by ECAD tools.
const MAX_SOURCE_FILE_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum stdout/stderr captured during quick `--version` toolchain probes.
const PROBE_MAX_OUTPUT_BYTES: usize = 8 * 1024;

/// Timeout for quick `--version` toolchain probes in `cad_status`.
const PROBE_TIMEOUT: Duration = Duration::from_secs(10);

/// Forbidden shared system temp roots rejected fail-closed (`ADR-0015`).
const FORBIDDEN_TEMP_ROOTS: [&str; 2] = ["/tmp", "/private/tmp"];

/// macOS `O_NOFOLLOW` open flag (`<sys/fcntl.h>`) rejecting leaf symlinks atomically.
const MACOS_O_NOFOLLOW: i32 = 0x0100;

/// macOS `O_NONBLOCK` open flag (`<sys/fcntl.h>`) preventing FIFO open hangs on the stdio thread.
const MACOS_O_NONBLOCK: i32 = 0x0004;

/// Production backend executing all 15 OwO Maker MCP tools locally with zero network I/O.
#[derive(Debug, Default, Clone)]
pub struct LocalCadBackend;

impl CadToolBackend for LocalCadBackend {
    fn call_tool(
        &self,
        tool_name: &str,
        arguments: &Value,
        config: &ServerConfig,
    ) -> Result<Value, ToolDomainError> {
        // Defense-in-depth `--read-only` check for direct library callers bypassing `dispatch_tool_call`.
        if config.read_only
            && find_tool_definition(tool_name).is_some_and(|def| def.requires_write(arguments))
        {
            return Err(ToolDomainError::read_only_blocked(tool_name));
        }

        match tool_name {
            "cad_status" => handle_cad_status(config),
            "ecad_inspect" => handle_ecad_inspect(arguments, config),
            "ecad_test_connections" => handle_ecad_test_connections(arguments, config),
            "ecad_route" => handle_ecad_route(arguments, config),
            "ecad_check_drc" => handle_ecad_check_drc(arguments, config),
            "ecad_export" => handle_ecad_export(arguments, config),
            "ecad_jobset" => handle_ecad_jobset(arguments, config),
            "mcad_build" => handle_mcad_build(arguments, config),
            "mcad_step_to_glb" => handle_mcad_step_to_glb(arguments, config),
            "mcad_inspect" => handle_mcad_inspect(arguments, config),
            "freecad_techdraw_export" => handle_freecad_techdraw_export(arguments, config),
            "blender_verify" => handle_blender_verify(arguments, config),
            "blender_render" => handle_blender_render(arguments, config),
            "fab_pack_pcbway" => handle_fab_pack_pcbway(arguments, config),
            "fab_pack_bambu" => handle_fab_pack_bambu(arguments, config),
            other => Err(ToolDomainError::new(
                "UNKNOWN_TOOL",
                format!("unrecognized tool '{other}'"),
            )),
        }
    }
}

/// Validates that `raw` is a single safe filename/identifier segment with no separators,
/// traversal tokens (`.`/`..`), or Unicode control characters, preventing `Path::join` escape.
pub(super) fn validate_safe_leaf_segment<'a>(
    raw: &'a str,
    label: &str,
) -> Result<&'a str, ToolDomainError> {
    if raw.is_empty() || raw == "." || raw == ".." {
        return Err(ToolDomainError::new(
            "INVALID_IDENTIFIER",
            format!("{label} must be a non-empty single path segment"),
        ));
    }
    if raw.contains('/') || raw.contains('\\') || raw.chars().any(char::is_control) {
        return Err(ToolDomainError::new(
            "INVALID_IDENTIFIER",
            format!("{label} must not contain path separators or control characters"),
        ));
    }
    Ok(raw)
}

/// Returns an error if `path` falls under `/tmp` or `/private/tmp`.
pub(super) fn reject_forbidden_temp_root(path: &Path, label: &str) -> Result<(), ToolDomainError> {
    for forbidden in FORBIDDEN_TEMP_ROOTS {
        if path.starts_with(Path::new(forbidden)) {
            return Err(ToolDomainError::new(
                "FORBIDDEN_TEMP_PATH",
                format!("{label} targets forbidden shared system temp root '{forbidden}'"),
            ));
        }
    }
    Ok(())
}

/// Rejects any symlink on `path` itself or on any intermediate directory component inside
/// `workspace_root` (catching `symlink_dir/child` escapes while allowing macOS system root symlinks
/// such as `/var -> /private/var` above the canonical workspace root).
pub(super) fn reject_symlinks_in_path(
    path: &Path,
    workspace_root: &Path,
    label: &str,
) -> Result<(), ToolDomainError> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(ToolDomainError::new(
            "SYMLINK_REJECTED",
            format!("{label} `{}` must not be a symlink", path.display()),
        ));
    }
    let canonical_ws = workspace_root
        .canonicalize()
        .unwrap_or_else(|_| workspace_root.to_path_buf());
    if let Ok(rel) = path.strip_prefix(&canonical_ws) {
        let mut cursor = canonical_ws.clone();
        for comp in rel.components() {
            cursor.push(comp);
            if let Ok(meta) = fs::symlink_metadata(&cursor)
                && meta.file_type().is_symlink()
            {
                return Err(ToolDomainError::new(
                    "SYMLINK_REJECTED",
                    format!("{label} traverses symlink component `{}`", cursor.display()),
                ));
            }
        }
    } else if let Some(parent) = path.parent()
        && let Ok(meta) = fs::symlink_metadata(parent)
        && meta.file_type().is_symlink()
    {
        return Err(ToolDomainError::new(
            "SYMLINK_REJECTED",
            format!(
                "{label} parent directory `{}` must not be a symlink",
                parent.display()
            ),
        ));
    }
    Ok(())
}

/// Resolves a workspace-relative or absolute path while rejecting Unicode control characters,
/// `..` parent traversal, and `/tmp` or `/private/tmp` (both lexically and via canonicalized
/// deepest existing ancestor, catching symlinks and `/tmp` CWD per `ADR-0015`).
pub(super) fn resolve_clean_path(
    raw: &str,
    workspace_root: &Path,
    label: &str,
) -> Result<PathBuf, ToolDomainError> {
    if raw.is_empty() {
        return Err(ToolDomainError::new(
            "INVALID_PATH",
            format!("{label} must not be empty"),
        ));
    }
    if raw.chars().any(char::is_control) {
        return Err(ToolDomainError::new(
            "INVALID_PATH",
            format!("{label} contains forbidden control characters"),
        ));
    }
    let candidate = PathBuf::from(raw);
    for comp in candidate.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(ToolDomainError::new(
                "INVALID_PATH",
                format!("{label} must not contain parent directory traversal '..'"),
            ));
        }
    }

    let base_root = workspace_root
        .canonicalize()
        .unwrap_or_else(|_| workspace_root.to_path_buf());
    let resolved = if candidate.is_absolute() {
        candidate
    } else {
        base_root.join(candidate)
    };
    reject_forbidden_temp_root(&resolved, label)?;

    let mut ancestor = resolved.as_path();
    loop {
        if let Ok(meta) = fs::symlink_metadata(ancestor)
            && meta.file_type().is_symlink()
        {
            if let Ok(target) = fs::read_link(ancestor) {
                let target_path = if target.is_absolute() {
                    target
                } else {
                    ancestor
                        .parent()
                        .map_or_else(|| target.clone(), |p| p.join(&target))
                };
                reject_forbidden_temp_root(&target_path, label)?;
            }
            if let Ok(canon) = fs::canonicalize(ancestor) {
                reject_forbidden_temp_root(&canon, label)?;
                break;
            }
            return Err(ToolDomainError::new(
                "SYMLINK_REJECTED",
                format!("{label} at `{}` is a dangling symlink", ancestor.display()),
            ));
        }
        if let Ok(canon) = fs::canonicalize(ancestor) {
            reject_forbidden_temp_root(&canon, label)?;
            break;
        }
        match ancestor.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => ancestor = parent,
            _ => break,
        }
    }

    Ok(resolved)
}

/// Resolves a workspace-relative path from `hardware/owo-board.toml`, strictly confining it inside
/// `workspace_root` with zero symlinks on any path component (`ADR-0002`, `ADR-0015`).
pub(super) fn resolve_manifest_workspace_path(
    workspace_root: &Path,
    raw: &str,
    label: &str,
) -> Result<PathBuf, ToolDomainError> {
    validate_manifest_relpath(label, raw)?;
    let canonical_root = fs::canonicalize(workspace_root).map_err(|err| {
        ToolDomainError::new(
            "IO_ERROR",
            format!(
                "failed to canonicalize workspace root `{}`: {err}",
                workspace_root.display()
            ),
        )
    })?;
    reject_forbidden_temp_root(&canonical_root, "workspace_root")?;

    let mut current = canonical_root.clone();
    for comp in Path::new(raw).components() {
        let Component::Normal(seg) = comp else {
            return Err(ToolDomainError::new(
                "MANIFEST_INVALID_PATH",
                format!("{label} must use normalized relative segments only"),
            ));
        };
        current.push(seg);
        let meta = fs::symlink_metadata(&current).map_err(|err| {
            ToolDomainError::new(
                "IO_ERROR",
                format!(
                    "failed to inspect {label} at `{}`: {err}",
                    current.display()
                ),
            )
        })?;
        if meta.file_type().is_symlink() {
            return Err(ToolDomainError::new(
                "SYMLINK_REJECTED",
                format!(
                    "{label} at `{}` must not traverse symlinks",
                    current.display()
                ),
            ));
        }
    }

    let canonical_leaf = fs::canonicalize(&current).map_err(|err| {
        ToolDomainError::new(
            "IO_ERROR",
            format!(
                "failed to canonicalize {label} at `{}`: {err}",
                current.display()
            ),
        )
    })?;
    reject_forbidden_temp_root(&canonical_leaf, label)?;
    if !canonical_leaf.starts_with(&canonical_root) {
        return Err(ToolDomainError::new(
            "PATH_OUTSIDE_WORKSPACE",
            format!("{label} escapes workspace root"),
        ));
    }
    Ok(canonical_leaf)
}

/// Resolves an optional string field from `args` via [`resolve_clean_path`].
pub(super) fn opt_clean_path(
    args: &Value,
    field: &str,
    workspace_root: &Path,
    label: &str,
) -> Result<Option<PathBuf>, ToolDomainError> {
    match opt_str(args, field) {
        Some(raw) => resolve_clean_path(raw, workspace_root, label).map(Some),
        None => Ok(None),
    }
}

/// Resolves an optional JSON array of path strings via [`resolve_clean_path`].
pub(super) fn resolve_path_array(
    args: &Value,
    field: &str,
    workspace_root: &Path,
    label_prefix: &str,
) -> Result<Vec<PathBuf>, ToolDomainError> {
    let mut out = Vec::new();
    if let Some(arr) = args.get(field).and_then(Value::as_array) {
        out.reserve(arr.len());
        for (idx, item) in arr.iter().enumerate() {
            if let Some(raw) = item.as_str() {
                out.push(resolve_clean_path(
                    raw,
                    workspace_root,
                    &format!("{label_prefix}[{idx}]"),
                )?);
            }
        }
    }
    Ok(out)
}

/// Validates and workspace-resolves a [`PathBuf`] in place.
pub(super) fn resolve_path_buf(
    path: &Path,
    workspace_root: &Path,
    label: &str,
) -> Result<PathBuf, ToolDomainError> {
    let raw = path.to_str().ok_or_else(|| {
        ToolDomainError::new("INVALID_PATH", format!("{label} must be valid UTF-8"))
    })?;
    resolve_clean_path(raw, workspace_root, label)
}

/// Reads a UTF-8 regular non-symlink file with `O_NOFOLLOW | O_NONBLOCK`, post-open `fstat`
/// regular-file verification, and a strict byte ceiling.
pub(super) fn read_bounded_utf8_file(path: &Path, label: &str) -> Result<String, ToolDomainError> {
    let meta = fs::symlink_metadata(path).map_err(|err| {
        ToolDomainError::new(
            "IO_ERROR",
            format!("failed to inspect {label} at `{}`: {err}", path.display()),
        )
    })?;
    if meta.file_type().is_symlink() {
        return Err(ToolDomainError::new(
            "SYMLINK_REJECTED",
            format!("{label} at `{}` must not be a symlink", path.display()),
        ));
    }
    if !meta.file_type().is_file() {
        return Err(ToolDomainError::new(
            "INVALID_INPUT",
            format!("{label} at `{}` must be a regular file", path.display()),
        ));
    }
    if meta.len() > MAX_SOURCE_FILE_BYTES {
        return Err(ToolDomainError::new(
            "FILE_TOO_LARGE",
            format!(
                "{label} at `{}` exceeds maximum size of {MAX_SOURCE_FILE_BYTES} bytes",
                path.display()
            ),
        ));
    }

    let file = OpenOptions::new()
        .read(true)
        .custom_flags(MACOS_O_NOFOLLOW | MACOS_O_NONBLOCK)
        .open(path)
        .map_err(|err| {
            ToolDomainError::new(
                "IO_ERROR",
                format!("failed to open {label} at `{}`: {err}", path.display()),
            )
        })?;

    // Re-verify opened fd via fstat to close the lstat-to-open TOCTOU window (e.g., FIFO swap).
    let fd_meta = file.metadata().map_err(|err| {
        ToolDomainError::new(
            "IO_ERROR",
            format!("failed to fstat {label} at `{}`: {err}", path.display()),
        )
    })?;
    if !fd_meta.file_type().is_file() {
        return Err(ToolDomainError::new(
            "INVALID_INPUT",
            format!("{label} at `{}` is not a regular file", path.display()),
        ));
    }

    let mut bytes = Vec::new();
    file.take(MAX_SOURCE_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|err| {
            ToolDomainError::new(
                "IO_ERROR",
                format!("failed to read {label} at `{}`: {err}", path.display()),
            )
        })?;
    if (bytes.len() as u64) > MAX_SOURCE_FILE_BYTES {
        return Err(ToolDomainError::new(
            "FILE_TOO_LARGE",
            format!(
                "{label} at `{}` grew beyond {MAX_SOURCE_FILE_BYTES} bytes while reading",
                path.display()
            ),
        ));
    }

    String::from_utf8(bytes).map_err(|err| {
        ToolDomainError::new(
            "INVALID_UTF8",
            format!("{label} at `{}` is not valid UTF-8: {err}", path.display()),
        )
    })
}

/// Extracts a required string field from a validated JSON object.
pub(super) fn req_str<'a>(args: &'a Value, field: &str) -> Result<&'a str, ToolDomainError> {
    args.get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| ToolDomainError::new("INVALID_ARGS", format!("missing string '{field}'")))
}

/// Extracts an optional string field from a validated JSON object.
pub(super) fn opt_str<'a>(args: &'a Value, field: &str) -> Option<&'a str> {
    args.get(field).and_then(Value::as_str)
}

/// Extracts an optional boolean field with default value.
pub(super) fn opt_bool(args: &Value, field: &str, default: bool) -> bool {
    args.get(field).and_then(Value::as_bool).unwrap_or(default)
}

/// Extracts an optional `u32` field, failing explicitly on overflow instead of silently falling back.
pub(super) fn opt_u32(args: &Value, field: &str, default: u32) -> Result<u32, ToolDomainError> {
    match args.get(field) {
        None => Ok(default),
        Some(val) => val
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .filter(|&n| n >= 1)
            .ok_or_else(|| {
                ToolDomainError::new(
                    "INVALID_ARGS",
                    format!("'{field}' must be an integer in 1..={}", u32::MAX),
                )
            }),
    }
}

/// Serializes any `Serialize` report into a JSON `Value`, mapping errors cleanly.
pub(super) fn to_json_value<T: serde::Serialize>(
    value: &T,
    label: &str,
) -> Result<Value, ToolDomainError> {
    serde_json::to_value(value).map_err(|err| {
        ToolDomainError::new(
            "SERIALIZE_ERROR",
            format!("failed to serialize {label}: {err}"),
        )
    })
}

fn probe_hardware_python_packages(
    workspace_canonical: &Path,
    staging_root: Option<&Path>,
    dyld_fallback_library_path: &OsString,
) -> (Value, Value) {
    let both_unavailable = |msg: String| {
        let val = json!({ "available": false, "error": msg });
        (val.clone(), val)
    };

    // Check generic `<workspace>/.venv` first, falling back to legacy `<workspace>/hardware/.venv`,
    // rejecting symlinks at every checked component before touching the interpreter.
    let candidate_layouts: [&[&str]; 2] = [&[".venv"], &["hardware", "hardware/.venv"]];
    let mut selected_venv_rel: Option<&str> = None;
    for components in candidate_layouts {
        let mut layout_ok = true;
        for rel in components {
            let dir = workspace_canonical.join(rel);
            match fs::symlink_metadata(&dir) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    return both_unavailable(format!("{rel} must not be a symlink"));
                }
                Ok(meta) if meta.file_type().is_dir() => {}
                _ => {
                    layout_ok = false;
                    break;
                }
            }
        }
        if layout_ok && let Some(venv_rel) = components.last() {
            let py = workspace_canonical.join(venv_rel).join("bin/python");
            if py.is_file() {
                selected_venv_rel = Some(venv_rel);
                break;
            }
        }
    }

    let Some(venv_rel) = selected_venv_rel else {
        return both_unavailable(".venv is not hydrated".to_owned());
    };
    let venv_python_label = format!("{venv_rel}/bin/python");
    let venv_python = workspace_canonical.join(&venv_python_label);
    let canonical_python = match fs::canonicalize(&venv_python) {
        Ok(p) => p,
        Err(err) => {
            return both_unavailable(format!("failed to canonicalize {venv_python_label}: {err}"));
        }
    };
    if let Err(err) = reject_forbidden_temp_root(&canonical_python, &venv_python_label) {
        return both_unavailable(err.message);
    }

    let probe_tmp = match staging_root {
        Some(root) => match StagedTempDir::create(root, "py-probe") {
            Ok(dir) => dir,
            Err(err) => return both_unavailable(format!("failed to create probe temp dir: {err}")),
        },
        None => {
            return both_unavailable(
                "staging root unavailable for isolated Python probe".to_owned(),
            );
        }
    };

    let mut spec = ProcessSpec::new(&venv_python, PROBE_TIMEOUT);
    spec.working_dir = Some(workspace_canonical.to_path_buf());
    spec.args = vec![
        OsString::from("-P"),
        OsString::from("-c"),
        OsString::from(
            "import importlib.metadata as m, importlib.util as u, json; \
             res = {}; \
             \nfor pkg, check in (\
                 ('build123d', lambda: bool(u.find_spec('build123d') and u.find_spec('OCP'))),\
                 ('cairosvg', lambda: (__import__('cairosvg') is not None)),\
             ):\n\
             \ttry:\n\
             \t\tassert check(), pkg + ' module missing'\n\
             \t\tres[pkg] = {'available': True, 'version': m.version(pkg)}\n\
             \texcept Exception as exc:\n\
             \t\tres[pkg] = {'available': False, 'error': str(exc)}\n\
             print(json.dumps(res))",
        ),
    ];
    spec.env_allowlist = vec![
        (
            OsString::from("PATH"),
            OsString::from(owo_mcad_bridge::DEFAULT_ALLOWLIST_PATH),
        ),
        (
            OsString::from("DYLD_FALLBACK_LIBRARY_PATH"),
            dyld_fallback_library_path.clone(),
        ),
        (
            OsString::from("TMPDIR"),
            probe_tmp.path().as_os_str().to_os_string(),
        ),
        (
            OsString::from("HOME"),
            probe_tmp.path().as_os_str().to_os_string(),
        ),
        (OsString::from("PYTHONSAFEPATH"), OsString::from("1")),
        (OsString::from("PYTHONNOUSERSITE"), OsString::from("1")),
        (
            OsString::from("PYTHONDONTWRITEBYTECODE"),
            OsString::from("1"),
        ),
    ];
    spec.max_stdout_bytes = PROBE_MAX_OUTPUT_BYTES;
    spec.max_stderr_bytes = PROBE_MAX_OUTPUT_BYTES;

    let format_pkg = |parsed: &Value, name: &str| -> Value {
        match parsed.get(name) {
            Some(entry) if entry.get("available") == Some(&Value::Bool(true)) => json!({
                "available": true,
                "version": entry.get("version").and_then(Value::as_str).unwrap_or("unknown"),
                "venv_python": venv_python.display().to_string(),
            }),
            Some(entry) => json!({
                "available": false,
                "error": entry.get("error").and_then(Value::as_str).unwrap_or("probe failed"),
            }),
            None => {
                json!({ "available": false, "error": format!("{name} missing from probe output") })
            }
        }
    };

    match run_isolated_process(&spec) {
        Ok(out) if out.success() => match serde_json::from_slice::<Value>(&out.stdout) {
            Ok(parsed) => (
                format_pkg(&parsed, "build123d"),
                format_pkg(&parsed, "cairosvg"),
            ),
            Err(_) => both_unavailable("invalid JSON from hardware python probe".to_owned()),
        },
        Ok(out) => both_unavailable(String::from_utf8_lossy(&out.stderr).trim().to_owned()),
        Err(err) => both_unavailable(err.to_string()),
    }
}

fn handle_cad_status(config: &ServerConfig) -> Result<Value, ToolDomainError> {
    let workspace_canonical = config
        .workspace_root
        .canonicalize()
        .unwrap_or_else(|_| config.workspace_root.clone());

    let (staging_root_path, staging_root, staging_error) =
        match resolve_staging_root(&workspace_canonical) {
            Ok(path) => {
                let display = path.display().to_string();
                (Some(path), Some(display), None)
            }
            Err(err) => (None, None, Some(err.to_string())),
        };

    let kicad = match resolve_kicad_cli() {
        Ok(bin) => match verify_kicad_version(&bin, &workspace_canonical) {
            Ok(ver) => json!({
                "available": true,
                "path": bin.display().to_string(),
                "version": ver.raw,
                "major": ver.major,
                "minor": ver.minor,
                "patch": ver.patch,
            }),
            Err(err) => json!({
                "available": false,
                "path": bin.display().to_string(),
                "error": err.to_string(),
            }),
        },
        Err(err) => json!({
            "available": false,
            "error": err.to_string(),
        }),
    };

    let (mcad, dyld_lib_path) = match McadBridgeConfig::for_repo_root(&workspace_canonical) {
        Ok(cfg) => {
            let mut spec = ProcessSpec::new(&cfg.uv_executable, PROBE_TIMEOUT);
            spec.args = vec![OsString::from("--version")];
            spec.max_stdout_bytes = PROBE_MAX_OUTPUT_BYTES;
            spec.max_stderr_bytes = PROBE_MAX_OUTPUT_BYTES;
            let uv_status = match run_isolated_process(&spec) {
                Ok(out) if out.success() => json!({
                    "available": true,
                    "uv_path": cfg.uv_executable.display().to_string(),
                    "uv_version": String::from_utf8_lossy(&out.stdout).trim().to_owned(),
                }),
                Ok(out) => json!({
                    "available": false,
                    "uv_path": cfg.uv_executable.display().to_string(),
                    "error": format!("uv --version exited with {:?}", out.exit_code),
                }),
                Err(err) => json!({
                    "available": false,
                    "uv_path": cfg.uv_executable.display().to_string(),
                    "error": err.to_string(),
                }),
            };
            (uv_status, cfg.dyld_fallback_library_path)
        }
        Err(err) => (
            json!({
                "available": false,
                "error": err.to_string(),
            }),
            OsString::from("/opt/homebrew/lib"),
        ),
    };
    let (build123d, cairosvg) = probe_hardware_python_packages(
        &workspace_canonical,
        staging_root_path.as_deref(),
        &dyld_lib_path,
    );

    let blender = match resolve_blender_binary() {
        Ok(bin) => match verify_blender_version(&bin) {
            Ok(ver) => json!({
                "available": true,
                "path": bin.display().to_string(),
                "version": ver.raw,
                "major": ver.major,
                "minor": ver.minor,
                "patch": ver.patch,
            }),
            Err(err) => json!({
                "available": false,
                "path": bin.display().to_string(),
                "error": err.to_string(),
            }),
        },
        Err(err) => json!({
            "available": false,
            "error": err.to_string(),
        }),
    };

    let bambu_slicer = match detect_bambu_studio_cli() {
        Some(bin) => json!({
            "available": true,
            "path": bin.display().to_string(),
        }),
        None => json!({
            "available": false,
        }),
    };

    let gates_file = default_gates_path(&workspace_canonical);
    let release_gates = if gates_file.is_file() {
        match load_release_gates(&gates_file) {
            Ok(cfg) => json!({
                "loaded": true,
                "path": gates_file.display().to_string(),
                "schema_version": cfg.schema_version,
                "gate_count": cfg.gates.len(),
                "gates": cfg.gates,
            }),
            Err(err) => json!({
                "loaded": false,
                "path": gates_file.display().to_string(),
                "error": err.to_string(),
            }),
        }
    } else {
        json!({
            "loaded": false,
            "path": gates_file.display().to_string(),
        })
    };

    let manifest_file = default_board_manifest_path(&workspace_canonical);
    let board_manifest = if manifest_file.is_file() {
        match load_board_manifest(&workspace_canonical) {
            Ok(m) => {
                let target_names: Vec<&str> = m.targets.keys().map(String::as_str).collect();
                json!({
                    "loaded": true,
                    "path": manifest_file.display().to_string(),
                    "schema_version": m.schema_version,
                    "family": m.family,
                    "passive_bom_max_family_skus": m.passive_bom_max_family_skus,
                    "targets": target_names,
                    "gate1_hold": m.gate1_hold,
                })
            }
            Err(err) => json!({
                "loaded": false,
                "path": manifest_file.display().to_string(),
                "error": err.message,
            }),
        }
    } else {
        json!({
            "loaded": false,
            "path": manifest_file.display().to_string(),
        })
    };

    Ok(json!({
        "server": SERVER_NAME,
        "version": config.server_version,
        "read_only": config.read_only,
        "workspace_root": workspace_canonical.display().to_string(),
        "staging_root": staging_root,
        "staging_error": staging_error,
        "toolchains": {
            "kicad_cli": kicad,
            "mcad_uv": mcad,
            "build123d": build123d,
            "cairosvg": cairosvg,
            "blender": blender,
            "bambu_studio": bambu_slicer,
        },
        "release_gates": release_gates,
        "board_manifest": board_manifest,
    }))
}

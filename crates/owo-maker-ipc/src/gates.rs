//! Shared offline `release-gates.toml` confinement and evaluation (`owo-maker dfm gates` / `maker.dfm_gates`).

use std::fs;
use std::path::{Path, PathBuf};

use owo_fab_pack::{ReleaseMode, default_gates_path, evaluate_release_gates, load_release_gates};
use serde_json::{Value, json};

use crate::transport::validate_path_hygiene;

/// Forbidden shared system temp roots rejected fail-closed (`ADR-0014` / `ADR-0015`).
const FORBIDDEN_TEMP_ROOTS: [&str; 2] = ["/tmp", "/private/tmp"];

/// Checks whether a canonicalized path targets a forbidden shared system temp root.
fn is_forbidden_temp_path(path: &Path) -> bool {
    FORBIDDEN_TEMP_ROOTS
        .iter()
        .any(|forbidden| path.starts_with(Path::new(forbidden)))
}

/// Structured outcome from evaluating `release-gates.toml`.
#[derive(Debug, Clone)]
pub struct DfmGatesReport {
    /// Canonical resolved `release-gates.toml` path (or fallback path on error).
    pub gates_path: PathBuf,
    /// String label for the evaluated release mode (`prototype` or `production`).
    pub mode_label: &'static str,
    /// `true` when evaluation passed under `mode`.
    pub passed: bool,
    /// `true` when zero blocking gates remain open.
    pub all_blocking_gates_closed: bool,
    /// Number of open blocking gates.
    pub open_blocking_count: usize,
    /// Canonical JSON payload shared by CLI `--json` and `maker.dfm_gates`.
    pub payload: Value,
    /// Diagnostic error message when `passed == false`.
    pub error: Option<String>,
}

/// Resolves and confines the `release-gates.toml` path fail-closed against symlink escapes and `/tmp`.
/// When `confine_absolute` is `true` (RPC/MCP path), absolute paths outside `workspace` are also rejected.
pub fn resolve_confined_gates_path(
    workspace: &Path,
    explicit_path: Option<&Path>,
    confine_absolute: bool,
) -> Result<PathBuf, String> {
    if let Some(p) = explicit_path {
        validate_path_hygiene(p, "gates_path").map_err(|e| e.to_string())?;
    }
    let canonical_workspace = fs::canonicalize(workspace).map_err(|err| {
        format!(
            "failed to canonicalize workspace `{}`: {err}",
            workspace.display()
        )
    })?;
    if is_forbidden_temp_path(&canonical_workspace) {
        return Err(format!(
            "workspace `{}` resolves inside forbidden shared temp root",
            canonical_workspace.display()
        ));
    }

    let (candidate, confine_to_workspace) = match explicit_path {
        Some(p) if p.is_absolute() => (p.to_path_buf(), confine_absolute),
        Some(p) => (canonical_workspace.join(p), true),
        None => (default_gates_path(&canonical_workspace), true),
    };

    let Some(parent) = candidate.parent() else {
        return Err(format!(
            "release gates path `{}` has no parent directory",
            candidate.display()
        ));
    };
    let Some(file_name) = candidate.file_name() else {
        return Err(format!(
            "release gates path `{}` has no file name",
            candidate.display()
        ));
    };

    let canonical_parent = fs::canonicalize(parent).map_err(|err| {
        format!(
            "failed to canonicalize release gates directory `{}`: {err}",
            parent.display()
        )
    })?;
    if is_forbidden_temp_path(&canonical_parent) {
        return Err(format!(
            "release gates path `{}` resolves inside forbidden shared temp root",
            canonical_parent.display()
        ));
    }
    if confine_to_workspace && !canonical_parent.starts_with(&canonical_workspace) {
        return Err(format!(
            "release gates path `{}` escapes workspace `{}` via symlink",
            candidate.display(),
            canonical_workspace.display()
        ));
    }

    Ok(canonical_parent.join(file_name))
}

/// Evaluates `release-gates.toml` offline via `owo-fab-pack` and returns a canonical [`DfmGatesReport`].
#[must_use]
pub fn run_dfm_gates_report(
    workspace: &Path,
    explicit_path: Option<&Path>,
    mode: ReleaseMode,
    confine_absolute: bool,
) -> DfmGatesReport {
    let mode_label = match mode {
        ReleaseMode::Prototype => "prototype",
        ReleaseMode::Production => "production",
    };

    let fallback_path = explicit_path
        .map(Path::to_path_buf)
        .unwrap_or_else(|| default_gates_path(workspace));

    let resolved = match resolve_confined_gates_path(workspace, explicit_path, confine_absolute) {
        Ok(path) => path,
        Err(err) => return dfm_gates_error_report(fallback_path, mode_label, err),
    };

    let cfg = match load_release_gates(&resolved) {
        Ok(cfg) => cfg,
        Err(err) => {
            return dfm_gates_error_report(
                resolved,
                mode_label,
                format!("failed to load release gates: {err}"),
            );
        }
    };

    match evaluate_release_gates(&cfg, mode, resolved.display().to_string()) {
        Ok(eval) => {
            let open_blocking_count = eval.snapshot.open_blocking_gate_ids.len();
            let all_blocking_gates_closed = eval.snapshot.all_blocking_gates_closed;
            let payload = json!({
                "local_only": true,
                "allow_cloud_upload": false,
                "gates_path": resolved.display().to_string(),
                "mode": mode_label,
                "passed": true,
                "hold_banner": eval.hold_banner,
                "open_blocking_count": open_blocking_count,
                "open_blocking_ids": eval.snapshot.open_blocking_gate_ids,
                "gates": eval.snapshot.gates,
            });
            DfmGatesReport {
                gates_path: resolved,
                mode_label,
                passed: true,
                all_blocking_gates_closed,
                open_blocking_count,
                payload,
                error: None,
            }
        }
        Err(err) => dfm_gates_error_report(resolved, mode_label, err.to_string()),
    }
}

fn dfm_gates_error_report(
    gates_path: PathBuf,
    mode_label: &'static str,
    err_msg: String,
) -> DfmGatesReport {
    let payload = json!({
        "local_only": true,
        "allow_cloud_upload": false,
        "gates_path": gates_path.display().to_string(),
        "mode": mode_label,
        "passed": false,
        "error": err_msg,
    });
    DfmGatesReport {
        gates_path,
        mode_label,
        passed: false,
        all_blocking_gates_closed: false,
        open_blocking_count: 0,
        payload,
        error: Some(err_msg),
    }
}

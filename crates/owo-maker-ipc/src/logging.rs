//! Structured JSONL logging (`~/Library/Logs/OwO/maker.jsonl`) and live `[logging]`
//! configuration parsing for OwO Maker (`policies/logging.md`, `ADR-0002`).
//!
//! Wraps [`owo_ctl::logging::OwoLogger`] with:
//! - Precedence resolution: `OWO_LOG` > `logging.services.maker` > `logging.level` > `info`.
//! - Bounded, symlink-rejecting (`O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK` + post-open `fstat`)
//!   `~/.config/owo/owo.toml` `[logging]` parsing for startup hydration and standalone `kqueue`
//!   hot reload.
//! - `owod` `StateTable` (`("control", "logging")`) and `logging.changed` JSON payload parsing.
//! - Fail-safe single-warning `stderr` fallback so sink I/O or permission failures never crash
//!   `owo-maker` (`RULE-025`, `policies/logging.md` §3.1 & §5.1).

use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};

use owo_ctl::{
    DEFAULT_MAX_FILE_MB, DEFAULT_MAX_ROTATED_FILES, LogContext, LogLevel, LoggerConfig,
    MAX_MAX_FILE_MB, MAX_MAX_ROTATED_FILES, MIN_MAX_FILE_MB, MIN_MAX_ROTATED_FILES, OwoLogger,
};
use serde_json::{Map, Value};

use crate::service::SERVICE_NAME;

/// Maximum `owo.toml` size read for `[logging]` hydration/reload (256 KiB).
const MAX_OWO_CONFIG_BYTES: usize = 256 * 1024;

/// Ensures sink write failures emit a single plain-English warning to `stderr` instead of flooding.
static SINK_WARNED: AtomicBool = AtomicBool::new(false);

/// Parsed `[logging]` settings from `~/.config/owo/owo.toml` or `owod` `StateTable` / `logging.changed`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MakerLoggingSettings {
    /// Global default log level (`logging.level`, default `Info`).
    pub level: LogLevel,
    /// Optional per-service override (`logging.services.maker`).
    pub service_level: Option<LogLevel>,
    /// Rotation size threshold in MiB (`1..=256`, default `10`).
    pub max_file_mb: u64,
    /// Retained rotated file count (`1..=32`, default `5`).
    pub max_rotated_files: usize,
}

impl Default for MakerLoggingSettings {
    fn default() -> Self {
        Self {
            level: LogLevel::Info,
            service_level: None,
            max_file_mb: DEFAULT_MAX_FILE_MB,
            max_rotated_files: DEFAULT_MAX_ROTATED_FILES,
        }
    }
}

impl MakerLoggingSettings {
    /// Resolves the configured level for `service_id = "maker"` (`logging.services.maker` >
    /// `logging.level` > `info`). `OWO_LOG` precedence is enforced automatically by
    /// [`OwoLogger::effective_level`].
    #[must_use]
    pub const fn effective_configured_level(&self) -> LogLevel {
        match self.service_level {
            Some(override_level) => override_level,
            None => self.level,
        }
    }
}

/// Resolves the canonical hub config path `~/.config/owo/owo.toml`.
#[must_use]
fn default_owo_config_path() -> Option<PathBuf> {
    std::env::var_os("HOME").map(|home| {
        PathBuf::from(home)
            .join(".config")
            .join("owo")
            .join("owo.toml")
    })
}

/// Resolves `owo.toml` as a sibling of `maker_config_path` when non-empty, falling back to
/// `~/.config/owo/owo.toml`.
#[must_use]
pub fn resolve_owo_config_path(maker_config_path: &Path) -> Option<PathBuf> {
    if !maker_config_path.as_os_str().is_empty()
        && let Some(parent) = maker_config_path.parent()
        && !parent.as_os_str().is_empty()
    {
        return Some(parent.join("owo.toml"));
    }
    default_owo_config_path()
}

/// Reads a bounded private regular file using `O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK` and
/// post-open `fstat` verification (`is_file()` and non-group/world-writable `mode & 0o022 == 0`).
/// Returns `Ok(None)` when the path does not exist.
pub(crate) fn read_bounded_private_file_bytes(
    path: &Path,
    max_bytes: usize,
) -> Result<Option<Vec<u8>>, String> {
    let lstat = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(format!("stat {}: {err}", path.display())),
    };
    if lstat.file_type().is_symlink() {
        return Err(format!("refusing symlink config file: {}", path.display()));
    }
    if !lstat.is_file() {
        return Err(format!(
            "config path is not a regular file: {}",
            path.display()
        ));
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .map_err(|err| format!("open {}: {err}", path.display()))?;
    let fstat = file
        .metadata()
        .map_err(|err| format!("fstat {}: {err}", path.display()))?;
    if !fstat.is_file() {
        return Err(format!(
            "opened config path is not a regular file: {}",
            path.display()
        ));
    }
    let mode = fstat.permissions().mode() & 0o777;
    if mode & 0o022 != 0 {
        return Err(format!(
            "refusing group/world-writable config file ({mode:04o}): {}",
            path.display()
        ));
    }
    let mut buf = Vec::new();
    file.take((max_bytes + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|err| format!("read {}: {err}", path.display()))?;
    if buf.len() > max_bytes {
        return Err(format!(
            "config file exceeds maximum size ({max_bytes} bytes): {}",
            path.display()
        ));
    }
    Ok(Some(buf))
}

/// Parses `[logging]` settings from an `owo.toml` string fail-closed.
///
/// Missing `[logging]` sections return default settings (`info`, `10 MiB`, `5` rotated files).
/// Malformed TOML or invalid log level strings return `Err` so live reload preserves the
/// last-known-good level.
pub fn parse_logging_settings_from_toml(raw: &str) -> Result<MakerLoggingSettings, String> {
    let root: toml::Value =
        toml::from_str(raw).map_err(|err| format!("invalid owo.toml TOML: {err}"))?;
    let Some(logging_val) = root.get("logging") else {
        return Ok(MakerLoggingSettings::default());
    };
    let Some(logging_tbl) = logging_val.as_table() else {
        return Err("[logging] must be a TOML table".to_owned());
    };

    let mut settings = MakerLoggingSettings::default();
    if let Some(level_val) = logging_tbl.get("level") {
        let level_str = level_val
            .as_str()
            .ok_or_else(|| "logging.level must be a string".to_owned())?;
        settings.level = LogLevel::from_str(level_str)?;
    }

    if let Some(services_val) = logging_tbl.get("services") {
        let services_tbl = services_val
            .as_table()
            .ok_or_else(|| "logging.services must be a TOML table".to_owned())?;
        if let Some(maker_val) = services_tbl.get(SERVICE_NAME) {
            let maker_str = maker_val
                .as_str()
                .ok_or_else(|| "logging.services.maker must be a string".to_owned())?;
            settings.service_level = Some(LogLevel::from_str(maker_str)?);
        }
    }

    if let Some(mb_val) = logging_tbl.get("max_file_mb") {
        let raw_mb = mb_val
            .as_integer()
            .ok_or_else(|| "logging.max_file_mb must be an integer".to_owned())?;
        let mb = u64::try_from(raw_mb)
            .map_err(|_| "logging.max_file_mb must be a positive integer".to_owned())?;
        if !(MIN_MAX_FILE_MB..=MAX_MAX_FILE_MB).contains(&mb) {
            return Err(format!(
                "logging.max_file_mb must be between {MIN_MAX_FILE_MB} and {MAX_MAX_FILE_MB}"
            ));
        }
        settings.max_file_mb = mb;
    }

    if let Some(rot_val) = logging_tbl.get("max_rotated_files") {
        let raw_rot = rot_val
            .as_integer()
            .ok_or_else(|| "logging.max_rotated_files must be an integer".to_owned())?;
        let rot = usize::try_from(raw_rot)
            .map_err(|_| "logging.max_rotated_files must be a positive integer".to_owned())?;
        if !(MIN_MAX_ROTATED_FILES..=MAX_MAX_ROTATED_FILES).contains(&rot) {
            return Err(format!(
                "logging.max_rotated_files must be between {MIN_MAX_ROTATED_FILES} and {MAX_MAX_ROTATED_FILES}"
            ));
        }
        settings.max_rotated_files = rot;
    }

    Ok(settings)
}

/// Parses `[logging]` level settings from an `owod` `StateTable` (`("control", "logging")`) or
/// `logging.changed` JSON payload fail-closed. Returns `None` if no valid level/services fields
/// are present or if any present level/services field is invalid.
#[must_use]
pub fn parse_logging_settings_from_json(
    payload: &Map<String, Value>,
) -> Option<MakerLoggingSettings> {
    let mut settings = MakerLoggingSettings::default();
    let mut saw_level_or_services = false;

    if let Some(level_val) = payload.get("level") {
        let level_str = level_val.as_str()?;
        settings.level = LogLevel::from_str(level_str).ok()?;
        saw_level_or_services = true;
    }

    if let Some(services_val) = payload.get("services") {
        let services_map = services_val.as_object()?;
        if let Some(maker_val) = services_map.get(SERVICE_NAME) {
            let maker_str = maker_val.as_str()?;
            settings.service_level = Some(LogLevel::from_str(maker_str).ok()?);
        }
        saw_level_or_services = true;
    }

    saw_level_or_services.then_some(settings)
}

fn load_logging_settings_or_warn(path: &Path) -> MakerLoggingSettings {
    match read_bounded_private_file_bytes(path, MAX_OWO_CONFIG_BYTES) {
        Ok(Some(bytes)) => match std::str::from_utf8(&bytes) {
            Ok(raw) => match parse_logging_settings_from_toml(raw) {
                Ok(settings) => settings,
                Err(err) => {
                    let _ = writeln!(
                        io::stderr(),
                        "owo-maker: ignoring invalid [logging] in {} (using defaults): {err}",
                        path.display()
                    );
                    MakerLoggingSettings::default()
                }
            },
            Err(err) => {
                let _ = writeln!(
                    io::stderr(),
                    "owo-maker: ignoring non-UTF-8 {} (using defaults): {err}",
                    path.display()
                );
                MakerLoggingSettings::default()
            }
        },
        Ok(None) => MakerLoggingSettings::default(),
        Err(err) => {
            let _ = writeln!(
                io::stderr(),
                "owo-maker: unable to read {} for [logging] (using defaults): {err}",
                path.display()
            );
            MakerLoggingSettings::default()
        }
    }
}

fn build_logger_config(
    owo_config_path: Option<&Path>,
    log_dir: Option<PathBuf>,
    env_override: Option<Option<LogLevel>>,
) -> (LoggerConfig, MakerLoggingSettings) {
    let settings = owo_config_path
        .map(load_logging_settings_or_warn)
        .unwrap_or_default();
    let mut cfg = LoggerConfig::for_service(SERVICE_NAME)
        .with_max_file_mb(settings.max_file_mb)
        .with_max_rotated_files(settings.max_rotated_files);
    cfg.level = settings.effective_configured_level();
    cfg.log_dir = log_dir;
    if let Some(explicit_env) = env_override {
        cfg.env_override = explicit_env;
    }
    (cfg, settings)
}

/// Constructs an isolated [`OwoLogger`] for `service = "maker"`, hydrated from `owo_config_path`
/// when present. Primarily used by tests and per-instance services.
pub fn create_maker_logger(
    owo_config_path: Option<&Path>,
    log_dir: Option<PathBuf>,
    env_override: Option<LogLevel>,
) -> io::Result<OwoLogger> {
    let (cfg, _) = build_logger_config(owo_config_path, log_dir, Some(env_override));
    OwoLogger::new(cfg)
}

/// Initializes the process-wide [`OwoLogger`] singleton for `service = "maker"`, reading initial
/// `[logging]` settings from `owo_config_path` (or `~/.config/owo/owo.toml`) and honoring `OWO_LOG`.
pub fn init_maker_logger(
    owo_config_path: Option<&Path>,
    log_dir: Option<PathBuf>,
) -> io::Result<&'static OwoLogger> {
    let resolved_cfg = owo_config_path
        .map(Path::to_path_buf)
        .or_else(default_owo_config_path);
    let (cfg, settings) = build_logger_config(resolved_cfg.as_deref(), log_dir, None);
    let logger = OwoLogger::init_global(cfg)?;
    logger.set_level(settings.effective_configured_level());
    Ok(logger)
}

/// Emits a structured JSONL record to `logger` (or [`OwoLogger::global()`]) with fail-safe
/// single-warning `stderr` fallback on I/O or permission errors (`RULE-025`).
pub fn emit_maker_log(
    logger: Option<&OwoLogger>,
    level: LogLevel,
    target: &str,
    event: &str,
    ctx: LogContext<'_>,
    fields: Map<String, Value>,
) {
    let active = match logger {
        Some(l) => l,
        None => match OwoLogger::global() {
            Some(g) => g,
            None => return,
        },
    };
    if let Err(err) = active.emit(level, target, event, ctx, fields)
        && !SINK_WARNED.swap(true, Ordering::Relaxed)
    {
        let _ = writeln!(
            io::stderr(),
            "owo-maker: structured log sink disabled after error (service continues): {err}"
        );
    }
}

/// Convenience helper for daemon lifecycle events from `owo-maker-cli` without requiring a direct
/// `serde_json` dependency in the thin CLI crate.
pub fn emit_daemon_lifecycle_log(level: LogLevel, event: &str, pairs: &[(&str, &str)]) {
    let mut fields = Map::new();
    for (k, v) in pairs {
        fields.insert((*k).to_owned(), Value::String((*v).to_owned()));
    }
    emit_maker_log(
        None,
        level,
        "maker::cli",
        event,
        LogContext::default(),
        fields,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn toml_parsing_and_precedence() {
        let defaults = parse_logging_settings_from_toml("schema_version = 1\n");
        assert_eq!(defaults, Ok(MakerLoggingSettings::default()));

        let global_only = parse_logging_settings_from_toml(
            "[logging]\nlevel = \"warn\"\nmax_file_mb = 20\nmax_rotated_files = 8\n",
        );
        assert_eq!(
            global_only
                .as_ref()
                .map(MakerLoggingSettings::effective_configured_level),
            Ok(LogLevel::Warn)
        );

        let per_service = parse_logging_settings_from_toml(
            "[logging]\nlevel = \"error\"\n[logging.services]\nmaker = \"debug\"\n",
        );
        assert_eq!(
            per_service
                .as_ref()
                .map(MakerLoggingSettings::effective_configured_level),
            Ok(LogLevel::Debug)
        );

        assert!(parse_logging_settings_from_toml("[logging]\nlevel = \"noisy\"\n").is_err());
        assert!(parse_logging_settings_from_toml("[logging]\nmax_file_mb = 0\n").is_err());
        assert!(parse_logging_settings_from_toml("[logging]\nmax_rotated_files = 99\n").is_err());
    }

    #[test]
    fn json_parsing_and_precedence() {
        let mut map = Map::new();
        map.insert("level".into(), json!("warn"));
        map.insert("services".into(), json!({ "maker": "trace" }));
        let parsed = parse_logging_settings_from_json(&map);
        assert_eq!(
            parsed
                .as_ref()
                .map(MakerLoggingSettings::effective_configured_level),
            Some(LogLevel::Trace)
        );

        let mut bad = Map::new();
        bad.insert("level".into(), json!("bogus"));
        assert!(parse_logging_settings_from_json(&bad).is_none());
    }
}

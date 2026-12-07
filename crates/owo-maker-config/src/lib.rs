//! Fail-closed loader, validator, and atomic persistence for `~/.config/owo/maker.toml`
//! matching `.owo-spec/schemas/v1/maker.schema.json` and `ADR-0014` local-only invariants.

#[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
compile_error!("owo-maker-config only supports Apple Silicon macOS (aarch64-apple-darwin)");

mod error;
mod fs;

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

pub use error::{MakerConfigError, MakerConfigResult};
pub use fs::{load_default, load_from_path, save_default, save_to_path};

/// The only `schema_version` accepted by this loader (`maker.schema.json`).
pub const MAKER_SCHEMA_VERSION: u32 = 1;

/// Default local `0600` `AF_UNIX` Service RPC v1 control socket path (`maker.schema.json`).
pub const DEFAULT_CONTROL_SOCKET_PATH: &str =
    "~/Library/Application Support/owo/maker/control.sock";

/// Maximum accepted byte size of a `maker.toml` document (256 KiB).
pub const MAX_CONFIG_TOML_BYTES: usize = 256 * 1024;

/// Canonical config filename inside `~/.config/owo`.
pub const MAKER_CONFIG_FILENAME: &str = "maker.toml";

/// Environment variable overriding `~/.config/owo` (matches `owo-control` and `owo-print`).
pub const ENV_CONFIG_DIR: &str = "OWO_CONFIG_DIR";

/// Required POSIX mode for the private config directory (`rwx------`).
pub const CONFIG_DIR_MODE: u32 = 0o700;

/// Required POSIX mode for `maker.toml` (`rw-------`).
pub const CONFIG_FILE_MODE: u32 = 0o600;

/// Minimum allowed character length of `control_socket_path` (`maker.schema.json`).
const CONTROL_SOCKET_MIN_LEN: usize = 2;

/// Maximum allowed character length of `control_socket_path` (`maker.schema.json`).
const CONTROL_SOCKET_MAX_LEN: usize = 512;

/// Canonical `ADR-0014` analytic STEP B-Rep MCAD engine (`[mcad].engine`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum McadEngine {
    /// Python `build123d` on OpenCASCADE `arm64` wheels via `uv`.
    #[default]
    #[serde(rename = "build123d")]
    Build123d,
}

/// `[mcad]` configuration section (`maker.schema.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct McadConfig {
    /// Whether the local MCAD pipeline is enabled (default `true`).
    pub enabled: bool,
    /// Analytic B-Rep MCAD engine (default `"build123d"`).
    pub engine: McadEngine,
}

impl Default for McadConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            engine: McadEngine::Build123d,
        }
    }
}

/// Canonical `ADR-0014` local ECAD engine (`[ecad].engine`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum EcadEngine {
    /// KiCad 10 native `arm64` + headless `kicad-cli`.
    #[default]
    #[serde(rename = "kicad")]
    Kicad,
}

/// `[ecad]` configuration section (`maker.schema.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EcadConfig {
    /// Whether the local ECAD pipeline is enabled (default `true`).
    pub enabled: bool,
    /// Local ECAD engine (default `"kicad"`).
    pub engine: EcadEngine,
}

impl Default for EcadConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            engine: EcadEngine::Kicad,
        }
    }
}

/// `[blender]` configuration section (`maker.schema.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BlenderConfig {
    /// Whether headless Blender visuals/GLB export is enabled (default `true`).
    pub enabled: bool,
    /// Whether to use native Apple Silicon Metal GPU rendering (default `true`).
    pub metal_gpu: bool,
}

impl Default for BlenderConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            metal_gpu: true,
        }
    }
}

/// `[dfm]` configuration section (`maker.schema.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DfmConfig {
    /// Whether offline DFM verification is enabled (default `true`).
    pub enabled: bool,
    /// Hard `ADR-0014` denial: must always be `false` (zero cloud fab uploads).
    pub allow_cloud_upload: bool,
}

impl Default for DfmConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            allow_cloud_upload: false,
        }
    }
}

/// Top-level non-secret `~/.config/owo/maker.toml` configuration matching
/// `.owo-spec/schemas/v1/maker.schema.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MakerConfig {
    /// Required schema version; only [`MAKER_SCHEMA_VERSION`] (`1`) is accepted.
    pub schema_version: u32,
    /// Hard `ADR-0014` invariant: must always be `true` (zero cloud URNs or remote uploads).
    #[serde(default = "default_true")]
    pub local_only: bool,
    /// `0600` `AF_UNIX` Service RPC v1 socket path (`~/` or `/` prefix, no `..`, no `//`, no
    /// trailing slash or control chars).
    #[serde(default = "default_control_socket_path")]
    pub control_socket_path: String,
    /// `[mcad]` local MCAD engine configuration.
    #[serde(default)]
    pub mcad: McadConfig,
    /// `[ecad]` local ECAD engine configuration.
    #[serde(default)]
    pub ecad: EcadConfig,
    /// `[blender]` local Blender Metal GPU configuration.
    #[serde(default)]
    pub blender: BlenderConfig,
    /// `[dfm]` offline DFM verification configuration.
    #[serde(default)]
    pub dfm: DfmConfig,
}

impl Default for MakerConfig {
    fn default() -> Self {
        Self {
            schema_version: MAKER_SCHEMA_VERSION,
            local_only: true,
            control_socket_path: DEFAULT_CONTROL_SOCKET_PATH.to_owned(),
            mcad: McadConfig::default(),
            ecad: EcadConfig::default(),
            blender: BlenderConfig::default(),
            dfm: DfmConfig::default(),
        }
    }
}

impl MakerConfig {
    /// Parses and validates a `maker.toml` document (capped at [`MAX_CONFIG_TOML_BYTES`]).
    pub fn from_toml(raw: &str) -> MakerConfigResult<Self> {
        if raw.len() > MAX_CONFIG_TOML_BYTES {
            return Err(MakerConfigError::PayloadTooLarge {
                actual_bytes: raw.len() as u64,
                max_bytes: MAX_CONFIG_TOML_BYTES as u64,
            });
        }
        let config: Self = toml::from_str(raw).map_err(|err| MakerConfigError::Parse {
            message: err.to_string(),
        })?;
        config.validate()?;
        Ok(config)
    }

    /// Validates and serializes this configuration to canonical TOML.
    pub fn to_toml(&self) -> MakerConfigResult<String> {
        self.validate()?;
        toml::to_string_pretty(self).map_err(|err| MakerConfigError::Parse {
            message: err.to_string(),
        })
    }

    /// Pure fail-closed invariant check against `.owo-spec/schemas/v1/maker.schema.json`.
    pub fn validate(&self) -> MakerConfigResult<()> {
        if self.schema_version != MAKER_SCHEMA_VERSION {
            return Err(MakerConfigError::Validation {
                field: "schema_version",
                reason: format!(
                    "must be {MAKER_SCHEMA_VERSION} (got {})",
                    self.schema_version
                ),
            });
        }
        if !self.local_only {
            return Err(MakerConfigError::Validation {
                field: "local_only",
                reason: "ADR-0014 invariant requires local_only = true".to_owned(),
            });
        }
        validate_control_socket_path(&self.control_socket_path)?;
        if self.dfm.allow_cloud_upload {
            return Err(MakerConfigError::Validation {
                field: "dfm.allow_cloud_upload",
                reason: "ADR-0014 invariant requires dfm.allow_cloud_upload = false".to_owned(),
            });
        }
        Ok(())
    }

    /// Resolves [`Self::control_socket_path`] to an absolute [`PathBuf`], expanding a leading `~/`
    /// against `$HOME`.
    pub fn resolve_control_socket_path(&self) -> MakerConfigResult<PathBuf> {
        validate_control_socket_path(&self.control_socket_path)?;
        if !self.control_socket_path.starts_with("~/") {
            return Ok(PathBuf::from(&self.control_socket_path));
        }
        let home = std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .ok_or_else(|| MakerConfigError::UnsafePath {
                reason: "HOME is not set; cannot expand `~/` in control_socket_path".to_owned(),
            })?;
        self.resolve_control_socket_path_with_home(Path::new(&home))
    }

    /// Resolves [`Self::control_socket_path`] against an explicit `home` directory (for tests and
    /// alternate roots).
    pub fn resolve_control_socket_path_with_home(&self, home: &Path) -> MakerConfigResult<PathBuf> {
        validate_control_socket_path(&self.control_socket_path)?;
        if let Some(rest) = self.control_socket_path.strip_prefix("~/") {
            let home_path = validate_base_dir(home.to_path_buf(), "home")?;
            return Ok(home_path.join(rest));
        }
        Ok(PathBuf::from(&self.control_socket_path))
    }
}

/// Validates `control_socket_path` against every constraint in `maker.schema.json`:
/// - length `2..=512` Unicode scalar values
/// - prefix `~/` or `/`
/// - zero ASCII or Unicode control characters (`\x00-\x1f`, `\x7f`, `char::is_control`)
/// - final character is not space (`0x20`), control, or `/`
/// - no `..` path segment and no `//` sequence
pub fn validate_control_socket_path(raw: &str) -> MakerConfigResult<()> {
    let char_len = raw.chars().count();
    if !(CONTROL_SOCKET_MIN_LEN..=CONTROL_SOCKET_MAX_LEN).contains(&char_len) {
        return Err(MakerConfigError::Validation {
            field: "control_socket_path",
            reason: format!(
                "length must be {CONTROL_SOCKET_MIN_LEN}..={CONTROL_SOCKET_MAX_LEN} characters (got {char_len})"
            ),
        });
    }
    if !(raw.starts_with("~/") || raw.starts_with('/')) {
        return Err(MakerConfigError::Validation {
            field: "control_socket_path",
            reason: "must start with `~/` or `/`".to_owned(),
        });
    }
    if raw.chars().any(char::is_control) {
        return Err(MakerConfigError::Validation {
            field: "control_socket_path",
            reason: "must not contain control characters".to_owned(),
        });
    }
    if raw.ends_with('/') || raw.ends_with(' ') {
        return Err(MakerConfigError::Validation {
            field: "control_socket_path",
            reason: "must not end with `/` or whitespace".to_owned(),
        });
    }
    if raw.contains("//") {
        return Err(MakerConfigError::Validation {
            field: "control_socket_path",
            reason: "must not contain `//`".to_owned(),
        });
    }
    if raw.split('/').any(|segment| segment == "..") {
        return Err(MakerConfigError::Validation {
            field: "control_socket_path",
            reason: "must not contain `..` path traversal segments".to_owned(),
        });
    }
    Ok(())
}

/// Resolves the default `maker.toml` path from `OWO_CONFIG_DIR`, else `$HOME/.config/owo/maker.toml`.
pub fn default_config_path() -> MakerConfigResult<PathBuf> {
    default_config_path_with_env(|key| std::env::var_os(key))
}

/// Resolves the default `maker.toml` path using a caller-supplied environment lookup seam for
/// deterministic parallel unit tests.
pub fn default_config_path_with_env<F>(mut get_env: F) -> MakerConfigResult<PathBuf>
where
    F: FnMut(&str) -> Option<OsString>,
{
    if let Some(config_dir) = get_env(ENV_CONFIG_DIR).filter(|v| !v.is_empty()) {
        let dir = validate_base_dir(PathBuf::from(config_dir), ENV_CONFIG_DIR)?;
        return Ok(dir.join(MAKER_CONFIG_FILENAME));
    }
    let home =
        get_env("HOME")
            .filter(|v| !v.is_empty())
            .ok_or_else(|| MakerConfigError::UnsafePath {
                reason: "HOME is not set; cannot resolve ~/.config/owo/maker.toml".to_owned(),
            })?;
    let home_dir = validate_base_dir(PathBuf::from(home), "HOME")?;
    Ok(home_dir
        .join(".config")
        .join("owo")
        .join(MAKER_CONFIG_FILENAME))
}

/// Validates an absolute path for lexical hygiene (non-empty, absolute, no NUL/control bytes,
/// no `.` or `..` segments on raw `/` boundaries).
pub(crate) fn validate_safe_absolute_path(path: &Path, label: &str) -> MakerConfigResult<()> {
    let raw = path.as_os_str().as_encoded_bytes();
    if raw.is_empty() || raw.iter().any(|&b| b.is_ascii_control()) {
        return Err(MakerConfigError::UnsafePath {
            reason: format!("{label} must be non-empty and free of control bytes"),
        });
    }
    if let Some(utf8) = path.to_str()
        && utf8.chars().any(char::is_control)
    {
        return Err(MakerConfigError::UnsafePath {
            reason: format!("{label} must not contain Unicode control characters"),
        });
    }
    if !path.is_absolute() {
        return Err(MakerConfigError::UnsafePath {
            reason: format!("{label} must be an absolute path"),
        });
    }
    if raw
        .split(|&b| b == b'/')
        .any(|seg| seg == b"." || seg == b"..")
    {
        return Err(MakerConfigError::UnsafePath {
            reason: format!("{label} must not contain `.` or `..` path segments"),
        });
    }
    Ok(())
}

/// Validates an absolute base directory path (no NUL/control chars, no `.` or `..`).
fn validate_base_dir(path: PathBuf, label: &str) -> MakerConfigResult<PathBuf> {
    validate_safe_absolute_path(&path, label)?;
    Ok(path)
}

/// Serde default helper returning `true`.
fn default_true() -> bool {
    true
}

/// Serde default helper returning [`DEFAULT_CONTROL_SOCKET_PATH`].
fn default_control_socket_path() -> String {
    DEFAULT_CONTROL_SOCKET_PATH.to_owned()
}

//! Fail-closed loader and validator for `~/.config/owo/mcp-policy.toml`
//! matching `.owo-spec/schemas/v1/mcp-policy.schema.json`.

use std::collections::BTreeMap;
use std::ffi::{CString, OsStr, OsString};
use std::fs::{File, OpenOptions};
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};

use owo_maker_config::ENV_CONFIG_DIR;
use serde::{Deserialize, Serialize};

use crate::peer::current_euid;
use crate::transport::validate_path_hygiene;

/// Canonical policy filename inside `~/.config/owo`.
pub const MCP_POLICY_FILENAME: &str = "mcp-policy.toml";

/// Maximum accepted byte size of `mcp-policy.toml` (64 KiB).
pub const MAX_POLICY_BYTES: usize = 64 * 1024;

/// Schema-defined default capability tier for `services.maker.mode` when explicitly configured.
pub const DEFAULT_MAKER_SERVICE_MODE: PolicyTier = PolicyTier::ReadOnly;

/// Forbidden bits on the config directory (`0700` required).
const FORBIDDEN_DIR_BITS: u32 = 0o7077;
/// Forbidden bits on `mcp-policy.toml` (`0600` required).
const FORBIDDEN_FILE_BITS: u32 = 0o7177;

/// Capability tier from `.owo-spec/schemas/v1/mcp-policy.schema.json` (`$defs.policyTier`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PolicyTier {
    /// Service disabled; exposes zero tools and rejects all calls.
    Off,
    /// Safe read-only queries and verification only.
    ReadOnly,
    /// Mutating actions stage a Pillar 5 Micro-Approval Card for human confirmation.
    PromptUser,
    /// Staged non-destructive builds execute directly; baseline/config overwrites still stage Micro-Approval Cards.
    Allow,
}

impl PolicyTier {
    /// Returns the canonical kebab-case string matching `mcp-policy.schema.json`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::ReadOnly => "read-only",
            Self::PromptUser => "prompt-user",
            Self::Allow => "allow",
        }
    }
}

/// Effective fail-closed Maker policy resolved from `mcp-policy.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedPolicy {
    /// Effective capability tier for `services.maker`.
    pub tier: PolicyTier,
    /// Optional explicit wire tool allowlist from a selected profile.
    pub tool_allowlist: Option<Vec<String>>,
    /// Explicit wire tool denylist from a selected profile (always wins over allowlist).
    pub tool_denylist: Vec<String>,
    /// Diagnostic reason when policy failed closed to [`PolicyTier::Off`].
    pub fail_closed_reason: Option<String>,
}

impl LoadedPolicy {
    /// Constructs a fail-closed `Off` policy with `reason`.
    #[must_use]
    pub fn off(reason: impl Into<String>) -> Self {
        Self {
            tier: PolicyTier::Off,
            tool_allowlist: None,
            tool_denylist: Vec::new(),
            fail_closed_reason: Some(reason.into()),
        }
    }

    /// Returns `true` when `wire_tool` is permitted by the active tier and profile allow/deny lists.
    #[must_use]
    pub fn is_tool_permitted(&self, wire_tool: &str) -> bool {
        if self.tier == PolicyTier::Off {
            return false;
        }
        if self.tool_denylist.iter().any(|entry| entry == wire_tool) {
            return false;
        }
        if let Some(allowlist) = &self.tool_allowlist {
            return allowlist.iter().any(|entry| entry == wire_tool);
        }
        true
    }
}

/// Resolves the default `mcp-policy.toml` path from `OWO_CONFIG_DIR`, else `$HOME/.config/owo/mcp-policy.toml`.
pub fn default_policy_path() -> Result<PathBuf, String> {
    default_policy_path_with_env(|key| std::env::var_os(key))
}

/// Resolves the default `mcp-policy.toml` path using an injectable environment lookup seam.
pub fn default_policy_path_with_env<F>(mut get_env: F) -> Result<PathBuf, String>
where
    F: FnMut(&str) -> Option<OsString>,
{
    if let Some(config_dir) = get_env(ENV_CONFIG_DIR).filter(|v| !v.is_empty()) {
        let dir = PathBuf::from(config_dir);
        validate_path_hygiene(&dir, ENV_CONFIG_DIR).map_err(|e| e.to_string())?;
        return Ok(dir.join(MCP_POLICY_FILENAME));
    }
    let home = get_env("HOME").filter(|v| !v.is_empty()).ok_or_else(|| {
        "HOME is not set; cannot resolve ~/.config/owo/mcp-policy.toml".to_owned()
    })?;
    let home_dir = PathBuf::from(home);
    validate_path_hygiene(&home_dir, "HOME").map_err(|e| e.to_string())?;
    Ok(home_dir
        .join(".config")
        .join("owo")
        .join(MCP_POLICY_FILENAME))
}

/// Loads and validates `mcp-policy.toml` strictly fail-closed: any missing, symlinked,
/// wrong-owner, non-`0600`/`0700`, oversized, malformed, or invariant-violating policy
/// immediately resolves to [`PolicyTier::Off`].
#[must_use]
pub fn load_maker_policy(path: &Path, profile: Option<&str>) -> LoadedPolicy {
    match load_maker_policy_checked(path, profile) {
        Ok(policy) => policy,
        Err(reason) => LoadedPolicy::off(reason),
    }
}

fn load_maker_policy_checked(path: &Path, profile: Option<&str>) -> Result<LoadedPolicy, String> {
    validate_path_hygiene(path, "mcp-policy.toml path").map_err(|e| e.to_string())?;
    if !path.is_absolute() {
        return Err("mcp-policy.toml path must be absolute".to_owned());
    }
    let file_name = path
        .file_name()
        .ok_or_else(|| "mcp-policy.toml path missing filename".to_owned())?;
    let parent_dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| "mcp-policy.toml path missing parent directory".to_owned())?;

    let dir_file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(parent_dir)
        .map_err(|err| format!("cannot safely open policy directory: {err}"))?;
    verify_dir_fd(&dir_file)?;

    let file = open_file_nofollow_at(&dir_file, file_name)?;
    let bytes = read_verified_file(file)?;
    let raw = String::from_utf8(bytes)
        .map_err(|err| format!("mcp-policy.toml is not valid UTF-8: {err}"))?;

    parse_maker_policy_toml(&raw, profile)
}

fn verify_dir_fd(dir_file: &File) -> Result<(), String> {
    let meta = dir_file
        .metadata()
        .map_err(|err| format!("fstat policy directory failed: {err}"))?;
    if !meta.is_dir() {
        return Err("policy parent is not a directory".to_owned());
    }
    let expected_uid = current_euid();
    if meta.uid() != expected_uid {
        return Err(format!(
            "policy directory owned by uid {}, expected {expected_uid}",
            meta.uid()
        ));
    }
    let mode = meta.permissions().mode() & 0o7777;
    if mode & FORBIDDEN_DIR_BITS != 0 {
        return Err(format!(
            "policy directory has insecure mode {mode:04o} (must be 0700)"
        ));
    }
    Ok(())
}

fn open_file_nofollow_at(dir_file: &File, file_name: &OsStr) -> Result<File, String> {
    let c_name = CString::new(file_name.as_bytes())
        .map_err(|_| "policy filename contains interior NUL byte".to_owned())?;
    let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK;
    // SAFETY: `dir_file` is a valid open directory fd and `c_name` is a NUL-terminated C string.
    let raw_fd = unsafe { libc::openat(dir_file.as_raw_fd(), c_name.as_ptr(), flags) };
    if raw_fd < 0 {
        return Err(format!(
            "cannot safely open mcp-policy.toml (missing or symlinked): {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: `raw_fd` is a newly opened, unowned file descriptor returned by `openat`.
    let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    Ok(File::from(owned))
}

fn read_verified_file(file: File) -> Result<Vec<u8>, String> {
    let meta = file
        .metadata()
        .map_err(|err| format!("fstat mcp-policy.toml failed: {err}"))?;
    if !meta.is_file() {
        return Err("mcp-policy.toml is not a regular file".to_owned());
    }
    let expected_uid = current_euid();
    if meta.uid() != expected_uid {
        return Err(format!(
            "mcp-policy.toml owned by uid {}, expected {expected_uid}",
            meta.uid()
        ));
    }
    let mode = meta.permissions().mode() & 0o7777;
    if mode & FORBIDDEN_FILE_BITS != 0 {
        return Err(format!(
            "mcp-policy.toml has insecure mode {mode:04o} (must be 0600)"
        ));
    }
    if meta.len() > MAX_POLICY_BYTES as u64 {
        return Err(format!(
            "mcp-policy.toml exceeds maximum size of {MAX_POLICY_BYTES} bytes"
        ));
    }
    let mut buf = Vec::new();
    file.take((MAX_POLICY_BYTES as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|err| format!("failed reading mcp-policy.toml: {err}"))?;
    if buf.len() > MAX_POLICY_BYTES {
        return Err(format!(
            "mcp-policy.toml exceeds maximum size of {MAX_POLICY_BYTES} bytes"
        ));
    }
    Ok(buf)
}

fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPolicyFile {
    schema_version: i64,
    default_action: PolicyTier,
    #[serde(default = "default_true")]
    fail_closed_on_invalid: bool,
    #[serde(default = "default_true")]
    immutable_via_mcp: bool,
    #[serde(default)]
    services: BTreeMap<String, toml::Table>,
    #[serde(default)]
    profiles: BTreeMap<String, RawProfilePolicy>,
    #[serde(default)]
    audit: Option<toml::Table>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMakerServicePolicy {
    mode: PolicyTier,
    #[serde(default)]
    allow_cloud_upload: bool,
    #[serde(default)]
    allow_unapproved_writes: bool,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawProfilePolicy {
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    services: BTreeMap<String, PolicyTier>,
    #[serde(default)]
    tool_allowlist: Option<Vec<String>>,
    #[serde(default)]
    tool_denylist: Vec<String>,
}

/// Parses and validates a `mcp-policy.toml` document for `services.maker` (and optional `profile`).
pub fn parse_maker_policy_toml(raw: &str, profile: Option<&str>) -> Result<LoadedPolicy, String> {
    let parsed: RawPolicyFile = toml::from_str(raw)
        .map_err(|err| format!("invalid mcp-policy.toml syntax/schema: {err}"))?;

    if parsed.schema_version != 1 {
        return Err(format!(
            "unsupported mcp-policy schema_version {} (must be 1)",
            parsed.schema_version
        ));
    }
    if !parsed.fail_closed_on_invalid {
        return Err("fail_closed_on_invalid must be true (hard invariant)".to_owned());
    }
    if !parsed.immutable_via_mcp {
        return Err("immutable_via_mcp must be true (hard invariant)".to_owned());
    }
    let _ = parsed.audit.as_ref();

    let mut maker_tier = None;
    for (service_id, table) in &parsed.services {
        if !is_valid_identifier(service_id) {
            return Err(format!(
                "invalid service name '{service_id}' in mcp-policy.toml"
            ));
        }
        if service_id == "maker" {
            let maker: RawMakerServicePolicy = toml::Value::Table(table.clone())
                .try_into()
                .map_err(|err| format!("invalid services.maker policy: {err}"))?;
            if maker.allow_cloud_upload {
                return Err(
                    "services.maker.allow_cloud_upload must be false (ADR-0014 hard invariant)"
                        .to_owned(),
                );
            }
            if maker.allow_unapproved_writes {
                return Err(
                    "services.maker.allow_unapproved_writes must be false (Pillar 5 hard invariant)"
                        .to_owned(),
                );
            }
            maker_tier = Some(maker.mode);
        } else {
            let mode_val = table.get("mode").cloned().ok_or_else(|| {
                format!("services.{service_id} missing required 'mode' field in mcp-policy.toml")
            })?;
            let _tier: PolicyTier = mode_val.try_into().map_err(|err| {
                format!("invalid services.{service_id}.mode in mcp-policy.toml: {err}")
            })?;
        }
    }
    let base_tier = maker_tier.unwrap_or(parsed.default_action);

    // Validate every declared profile against mcp-policy.schema.json bounds fail-closed.
    for (name, prof) in &parsed.profiles {
        if !is_valid_identifier(name) {
            return Err(format!("invalid profile name '{name}' in mcp-policy.toml"));
        }
        if let Some(desc) = &prof.description
            && desc.chars().count() > 256
        {
            return Err(format!(
                "profile '{name}' description exceeds 256 characters"
            ));
        }
        for service_id in prof.services.keys() {
            if !is_valid_identifier(service_id) {
                return Err(format!(
                    "invalid service name '{service_id}' in profile '{name}'"
                ));
            }
        }
        if let Some(allow) = &prof.tool_allowlist {
            if allow.len() > 128 {
                return Err(format!("profile '{name}' tool_allowlist exceeds 128 items"));
            }
            for tool in allow {
                if !is_valid_wire_tool_name(tool) {
                    return Err(format!(
                        "invalid tool_allowlist entry '{tool}' in profile '{name}'"
                    ));
                }
            }
        }
        if prof.tool_denylist.len() > 128 {
            return Err(format!("profile '{name}' tool_denylist exceeds 128 items"));
        }
        for tool in &prof.tool_denylist {
            if !is_valid_wire_tool_name(tool) {
                return Err(format!(
                    "invalid tool_denylist entry '{tool}' in profile '{name}'"
                ));
            }
        }
    }

    if let Some(profile_name) = profile {
        let Some(prof) = parsed.profiles.get(profile_name) else {
            return Err(format!(
                "requested profile '{profile_name}' not found in mcp-policy.toml"
            ));
        };
        let effective_tier = prof.services.get("maker").copied().unwrap_or(base_tier);
        return Ok(LoadedPolicy {
            tier: effective_tier,
            tool_allowlist: prof.tool_allowlist.clone(),
            tool_denylist: prof.tool_denylist.clone(),
            fail_closed_reason: None,
        });
    }

    Ok(LoadedPolicy {
        tier: base_tier,
        tool_allowlist: None,
        tool_denylist: Vec::new(),
        fail_closed_reason: None,
    })
}

/// Validates service and profile identifiers against `^[a-z0-9][a-z0-9_-]{0,31}$` (`mcp-policy.schema.json`).
fn is_valid_identifier(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 32 {
        return false;
    }
    let first = bytes[0];
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// Validates wire tool names against `^owo_[a-z0-9]+_[a-z0-9_]+$` (`mcp-policy.schema.json`).
fn is_valid_wire_tool_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("owo_") else {
        return false;
    };
    let Some((svc, action)) = rest.split_once('_') else {
        return false;
    };
    !svc.is_empty()
        && !action.is_empty()
        && svc
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && action
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

#[cfg(test)]
mod tests {
    use super::{PolicyTier, parse_maker_policy_toml};

    #[test]
    fn open_world_drop_in_services_and_profiles_parse_cleanly() -> Result<(), String> {
        let raw = r#"
schema_version = 1
default_action = "off"

[audit]
enabled = true

[services.maker]
mode = "read-only"
allow_cloud_upload = false
allow_unapproved_writes = false

[services.dropin_laser]
mode = "prompt-user"
max_power_mw = 5000

[services.owo-cnc-2]
mode = "allow"

[profiles.maker]
description = "Maker with drop-in products"
[profiles.maker.services]
maker = "allow"
dropin_laser = "read-only"
owo-cnc-2 = "off"
"#;

        let base = parse_maker_policy_toml(raw, None)?;
        assert_eq!(base.tier, PolicyTier::ReadOnly);

        let prof = parse_maker_policy_toml(raw, Some("maker"))?;
        assert_eq!(prof.tier, PolicyTier::Allow);

        Ok(())
    }

    #[test]
    fn open_world_services_still_reject_invalid_ids_missing_mode_and_unknown_maker_fields() {
        let bad_service_id = r#"
schema_version = 1
default_action = "off"
[services.BAD_ID]
mode = "read-only"
"#;
        assert!(parse_maker_policy_toml(bad_service_id, None).is_err());

        let bad_profile_service_id = r#"
schema_version = 1
default_action = "off"
[profiles.maker.services]
BAD_ID = "read-only"
"#;
        assert!(parse_maker_policy_toml(bad_profile_service_id, Some("maker")).is_err());

        let missing_mode = r#"
schema_version = 1
default_action = "off"
[services.dropin_laser]
max_power_mw = 5000
"#;
        assert!(parse_maker_policy_toml(missing_mode, None).is_err());

        let invalid_mode = r#"
schema_version = 1
default_action = "off"
[services.dropin_laser]
mode = "bogus"
"#;
        assert!(parse_maker_policy_toml(invalid_mode, None).is_err());

        let unknown_maker_field = r#"
schema_version = 1
default_action = "off"
[services.maker]
mode = "read-only"
unexpected_knob = true
"#;
        assert!(parse_maker_policy_toml(unknown_maker_field, None).is_err());
    }
}

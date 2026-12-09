//! Internal library crate providing the 12-tool CAD/ECAD/MCAD/Blender/PCBWay/Bambu
//! registry and [`LocalCadBackend`] powering `libexec/owo-maker`.
//!
//! Wires all 7 offline hardware crates (`owo-cad-fs`, `owo-cad-core`,
//! `owo-kicad-compiler`, `owo-route`, `owo-mcad-bridge`, `owo-blender-bridge`, and
//! `owo-fab-pack`) behind one 12-tool registry and shared dispatch path (`RULE-027`).

#![forbid(unsafe_code)]

#[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
compile_error!("owo-cad-mcp only supports Apple Silicon macOS (aarch64-apple-darwin)");

use std::path::PathBuf;

mod backend;
mod dispatch;
mod logger;
pub mod manifest;
mod schema;

pub use backend::LocalCadBackend;
pub use dispatch::{CadToolBackend, DispatchOutcome, ToolDomainError, dispatch_tool_call};
pub use logger::{LogLevel, StructuredStderrLogger, redact_json_value};
pub use manifest::{BoardManifest, default_board_manifest_path, parse_board_manifest_str};
pub use schema::{tool_definitions_json, validate_against_schema};

/// Backend identifier reported in `cad_status` and structured logs.
pub const SERVER_NAME: &str = "owo-cad-mcp";

/// Runtime configuration shared across [`LocalCadBackend`] and [`dispatch_tool_call`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerConfig {
    /// Workspace root directory resolved for CAD/ECAD/MCAD inputs and staging.
    pub workspace_root: PathBuf,
    /// When `true`, blocks all write tools and `ecad_check_drc(save_board: true)` with `READ_ONLY_MODE`.
    pub read_only: bool,
    /// Version reported in `cad_status`.
    pub server_version: String,
}

impl ServerConfig {
    /// Creates a configuration for `workspace_root` using the crate's `CARGO_PKG_VERSION`.
    #[must_use]
    pub fn new(workspace_root: PathBuf, read_only: bool) -> Self {
        Self {
            workspace_root,
            read_only,
            server_version: env!("CARGO_PKG_VERSION").to_owned(),
        }
    }
}

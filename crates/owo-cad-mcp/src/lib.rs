//! Hand-rolled zero-network JSON-RPC 2.0 stdio MCP server and single-binary CLI for OwO CAD MCP.
//!
//! Wires all 7 offline `hardware/cad-mcp` crates (`owo-cad-fs`, `owo-cad-core`,
//! `owo-kicad-compiler`, `owo-route`, `owo-mcad-bridge`, `owo-blender-bridge`, and
//! `owo-fab-pack`) behind one 12-tool registry and shared dispatch path (`RULE-027`).

#![forbid(unsafe_code)]

#[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
compile_error!("owo-cad-mcp only supports Apple Silicon macOS (aarch64-apple-darwin)");

use std::path::PathBuf;

mod backend;
mod cli;
mod dispatch;
mod logger;
pub mod manifest;
mod schema;
mod transport;

pub use backend::LocalCadBackend;
pub use cli::{CliCommand, parse_cli_args, run_cli};
pub use dispatch::{CadToolBackend, DispatchOutcome, ToolDomainError, dispatch_tool_call};
pub use logger::{LogLevel, StructuredStderrLogger, redact_json_value};
pub use manifest::{BoardManifest, default_board_manifest_path, parse_board_manifest_str};
pub use schema::{tool_definitions_json, validate_against_schema};
pub use transport::run_mcp_io;

/// Maximum accepted JSON-RPC line frame size in bytes (1 MiB).
pub const MAX_FRAME_BYTES: usize = 1_048_576;

/// MCP server name advertised in `initialize.result.serverInfo.name`.
pub const SERVER_NAME: &str = "owo-cad-mcp";

/// Default MCP protocol version echoed when a client omits `protocolVersion`.
pub const DEFAULT_PROTOCOL_VERSION: &str = "2024-11-05";

/// Server runtime configuration shared across the stdio MCP server and CLI subcommands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerConfig {
    /// Workspace root directory resolved for CAD/ECAD/MCAD inputs and staging.
    pub workspace_root: PathBuf,
    /// When `true`, blocks all write tools and `ecad_check_drc(save_board: true)` with `READ_ONLY_MODE`.
    pub read_only: bool,
    /// Server version advertised in `serverInfo.version`.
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

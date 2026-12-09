//! Headless Apple Silicon zero-network daemon (`libexec/owo-maker`) serving OwO Maker
//! Pillar 5 Service RPC v1 (`control.sock`) and `owo-ctl/v1` (`owod.sock`).

#![forbid(unsafe_code)]

#[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
compile_error!("owo-maker-cli only supports Apple Silicon macOS (aarch64-apple-darwin)");

mod cli;

pub use cli::{
    CliCommand, HelpTopic, MAX_TIMEOUT_SECS, parse_cli_args, run_cli, usage_text, validate_cli_path,
};

//! Unified Apple Silicon zero-network CLI (`owo-maker`) over the OwO Maker workspace crates.

#![forbid(unsafe_code)]

#[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
compile_error!("owo-maker-cli only supports Apple Silicon macOS (aarch64-apple-darwin)");

mod cli;
mod doctor;

pub use cli::{
    CliCommand, HelpTopic, build_owo_ui_argv, parse_cli_args, run_cli, run_cli_with_probes,
    usage_text, validate_cli_path,
};
pub use doctor::{
    BINARY_NAME, DEFAULT_MACOS_FREECAD_BIN, DEFAULT_MACOS_FREECAD_CMD, ENV_OWO_FREECAD_BIN,
    FREECAD_PATH_NAMES, FREECAD_PROBE_MAX_OUTPUT_BYTES, FREECAD_PROBE_TIMEOUT, FreecadStatus,
    build_doctor_payload, probe_freecad, resolve_freecad_binary, resolve_freecad_binary_with_seams,
    write_human_doctor,
};

//! Zero-dependency CLI argument parser and dispatcher for `owo-maker`.

use std::fs;
use std::io::{BufRead, ErrorKind, Write};
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use owo_cad_mcp::{
    CadToolBackend, DispatchOutcome, ServerConfig, ToolDomainError, dispatch_tool_call,
};
use owo_fab_pack::{DfmCheckRequest, DfmProfile, DfmRuleStatus, ReleaseMode, run_dfm_check};
use owo_maker_config::{MakerConfig, MakerConfigError, default_config_path, load_from_path};
use owo_maker_ipc::{
    ConnectionGate, ControlSocketListener, CtlDaemonConfig, CtlDaemonState,
    DEFAULT_CONNECTION_IO_TIMEOUT, LAUNCHD_CONTROL_SOCKET_NAME, MAX_CONNECTIONS, MakerService,
    MakerServiceConfig, PollInterest, default_approvals_dir, default_control_socket_path,
    default_policy_path, resolve_socket_path, run_ctl_reconnect_loop_ref, run_dfm_gates_report,
    run_local_config_watcher, run_maker_mcp_socket_bridge, run_maker_mcp_stdio,
    serve_rpc_connection_with_shutdown, wait_ready,
};
use serde_json::{Map, Value, json};

/// Canonical `owo ui` surface identifier for OwO Maker.
const UI_SURFACE_ID: &str = "maker";
/// Canonical client-side subpaths accepted by `owo-maker ui --path`.
const UI_CANONICAL_SUBPATHS: [&str; 4] = ["health", "runs", "config", "approvals"];

use crate::doctor::{
    BINARY_NAME, FreecadStatus, build_doctor_payload, probe_freecad, write_human_doctor,
};

/// Forbidden shared system temp roots rejected fail-closed (`ADR-0014` / `ADR-0015`).
const FORBIDDEN_TEMP_ROOTS: [&str; 2] = ["/tmp", "/private/tmp"];

/// Upper bound for `--timeout-secs` so subprocess timeouts stay strictly bounded (`security.md`).
pub const MAX_TIMEOUT_SECS: u64 = 3_600;

/// Help topics supported by `owo-maker [--help]` and `owo-maker <subcommand> --help`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HelpTopic {
    /// Top-level `owo-maker` usage.
    Root,
    /// `owo-maker doctor` usage.
    Doctor,
    /// `owo-maker mcad` usage.
    Mcad,
    /// `owo-maker ecad` usage.
    Ecad,
    /// `owo-maker blender` usage.
    Blender,
    /// `owo-maker dfm` usage.
    Dfm,
    /// `owo-maker mcp` usage.
    Mcp,
    /// `owo-maker serve` usage.
    Serve,
    /// `owo-maker ui` usage.
    Ui,
}

/// Parsed CLI command for `owo-maker`.
#[derive(Debug, Clone, PartialEq)]
pub enum CliCommand {
    /// Verify local Apple Silicon installs of `uv`/`build123d`, `kicad-cli`, `blender`, and optional `freecad`.
    Doctor {
        /// Workspace root directory (`--workspace <dir>`, defaults to `.`).
        workspace: PathBuf,
        /// Emit machine-readable JSON instead of human-readable text.
        json_output: bool,
    },
    /// Invoke a single workspace tool via `owo-cad-mcp`'s validated dispatcher (`mcad`, `ecad`, `blender`, `dfm`).
    ToolCall {
        /// Underlying MCP tool name (e.g. `mcad_build`, `ecad_check_drc`, `blender_verify`, `fab_pack_pcbway`).
        tool_name: &'static str,
        /// Structured JSON object arguments validated against the tool's schema.
        arguments: Value,
        /// Workspace root directory (`--workspace <dir>`, defaults to `.`).
        workspace: PathBuf,
        /// Enforce `--read-only` write blocking.
        read_only: bool,
    },
    /// Evaluate declarative offline `release-gates.toml` via `owo-fab-pack`.
    DfmGates {
        /// Workspace root directory (`--workspace <dir>`, defaults to `.`).
        workspace: PathBuf,
        /// Optional explicit path to `release-gates.toml`.
        gates_path: Option<PathBuf>,
        /// Evaluation mode (`prototype` or `production`).
        mode: ReleaseMode,
        /// Emit machine-readable JSON instead of human-readable text.
        json_output: bool,
    },
    /// Run deterministic offline DFM rule profile checks (`pcbway`, `jlcpcb`, `oshpark`, `generic`).
    DfmCheck {
        /// Selected fabrication rule profile (`--profile <pcbway|jlcpcb|oshpark|generic>`).
        profile: DfmProfile,
        /// Workspace root directory (`--workspace <dir>`, defaults to `.`).
        workspace: PathBuf,
        /// Optional target fabrication directory (`--dir <path>`, defaults to workspace).
        dir: Option<PathBuf>,
        /// Optional explicit path to a JSON `DfmMetrics` file (`--metrics <path>`).
        metrics_path: Option<PathBuf>,
        /// Optional explicit `maker.toml` path (`--config <path>`).
        config_path: Option<PathBuf>,
        /// Emit machine-readable JSON identical to `owo_maker_dfm_check`.
        json_output: bool,
    },
    /// Run the zero-network Pillar 5 JSON-RPC 2.0 stdio MCP bridge (`owo_maker_*`).
    Mcp {
        /// Workspace root directory (`--workspace <dir>`, defaults to `.`).
        workspace: PathBuf,
        /// Optional explicit `mcp-policy.toml` path (`--policy <path>`).
        policy_path: Option<PathBuf>,
        /// Optional named profile in `mcp-policy.toml` (`--profile <name>`).
        profile: Option<String>,
        /// Optional running `control.sock` path to bridge over Service RPC v1 (`--socket <path>`).
        socket_path: Option<PathBuf>,
        /// Optional explicit `maker.toml` path (`--config <path>`).
        config_path: Option<PathBuf>,
        /// Optional explicit Micro-Approval Cards directory (`--approvals-dir <dir>`).
        approvals_dir: Option<PathBuf>,
        /// Clamp policy to read-only (`--read-only`).
        read_only: bool,
    },
    /// Serve Pillar 5 `owo_maker_*` Service RPC v1 over a `0600` `AF_UNIX` `control.sock`
    /// and connect to `owod.sock` (`owo-ctl/v1`) in the background.
    Serve {
        /// Workspace root directory (`--workspace <dir>`, defaults to `.`).
        workspace: PathBuf,
        /// Optional explicit `control.sock` path (`--socket <path>`).
        socket_path: Option<PathBuf>,
        /// Optional explicit `mcp-policy.toml` path (`--policy <path>`).
        policy_path: Option<PathBuf>,
        /// Optional named profile in `mcp-policy.toml` (`--profile <name>`).
        profile: Option<String>,
        /// Optional explicit `maker.toml` path (`--config <path>`).
        config_path: Option<PathBuf>,
        /// Optional explicit Micro-Approval Cards directory (`--approvals-dir <dir>`).
        approvals_dir: Option<PathBuf>,
        /// Clamp policy to read-only (`--read-only`).
        read_only: bool,
        /// Adopt `OwoMakerControlSocket` via `launch_activate_socket(3)` (`--launchd`).
        launchd: bool,
        /// Exit cleanly after this many idle seconds (`--idle-timeout-secs <N>`, default 120 with `--launchd`).
        idle_timeout_secs: Option<u64>,
        /// Optional explicit `owod.sock` path (`--owod-socket <path>`).
        owod_socket_path: Option<PathBuf>,
    },
    /// Launch the local `owo ui maker` surface via `owo-control` (Mux `owo-ui://` or loopback fallback).
    Ui {
        /// Optional validated client-side subpath (`health`, `runs`, `config`, `approvals`).
        subpath: Option<String>,
        /// Force standalone loopback browser fallback (`--browser`).
        browser: bool,
        /// Return immediately once the surface is open (`--detach`).
        detach: bool,
        /// Emit machine-readable JSON launcher output (`--json`).
        json_output: bool,
        /// Print the loopback URL without launching a browser (`--no-open`).
        no_open: bool,
    },
    /// Print CLI usage help for the requested topic.
    Help(HelpTopic),
    /// Print version string.
    Version,
}

/// Validates a CLI path argument fail-closed, rejecting empty strings, NUL/control characters,
/// `..` parent traversal, and forbidden shared `/tmp` or `/private/tmp` roots.
pub fn validate_cli_path(raw: &str, label: &str) -> Result<String, String> {
    if raw.is_empty() {
        return Err(format!("{label} must not be empty"));
    }
    if raw.bytes().any(|b| b == 0) || raw.chars().any(char::is_control) {
        return Err(format!(
            "{label} contains forbidden control or NUL characters"
        ));
    }
    let path = Path::new(raw);
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(format!(
                "{label} must not contain parent directory traversal '..'"
            ));
        }
    }
    for forbidden in FORBIDDEN_TEMP_ROOTS {
        if path.starts_with(Path::new(forbidden)) {
            return Err(format!(
                "{label} targets forbidden shared system temp root '{forbidden}'"
            ));
        }
    }
    Ok(raw.to_owned())
}

/// Consumes a required argument following `flag_name`, rejecting missing values and (optionally)
/// dash-prefixed sibling flags so `--workspace --json` fails closed.
fn take_flag_value<'a>(
    args: &'a [String],
    idx: &mut usize,
    flag_name: &str,
    reject_dash_prefix: bool,
) -> Result<&'a str, String> {
    *idx += 1;
    let Some(val) = args.get(*idx).map(String::as_str) else {
        return Err(format!("missing value after {flag_name}"));
    };
    if val.is_empty() || (reject_dash_prefix && val.starts_with('-')) {
        return Err(format!(
            "invalid value '{val}' after {flag_name} (expected non-flag argument)"
        ));
    }
    Ok(val)
}

/// Consumes a required path flag value and validates it fail-closed.
fn take_path_flag(args: &[String], idx: &mut usize, flag_name: &str) -> Result<String, String> {
    let raw = take_flag_value(args, idx, flag_name, true)?;
    validate_cli_path(raw, flag_name)
}

/// Parses a bounded positive timeout in seconds (`1..=MAX_TIMEOUT_SECS`).
fn parse_timeout_secs(raw: &str) -> Result<u64, String> {
    let secs: u64 = raw
        .parse()
        .map_err(|_| format!("invalid --timeout-secs '{raw}' (expected positive integer)"))?;
    if secs == 0 || secs > MAX_TIMEOUT_SECS {
        return Err(format!(
            "--timeout-secs must be between 1 and {MAX_TIMEOUT_SECS}"
        ));
    }
    Ok(secs)
}

/// Parses a JSON object string into a `serde_json::Map`.
fn parse_json_object(raw: &str, label: &str) -> Result<Map<String, Value>, String> {
    let parsed: Value =
        serde_json::from_str(raw).map_err(|err| format!("invalid {label} JSON payload: {err}"))?;
    match parsed {
        Value::Object(map) => Ok(map),
        _ => Err(format!("{label} payload must be a JSON object")),
    }
}

/// Parses CLI arguments (excluding `argv[0]`) without any external argument-parsing crate.
pub fn parse_cli_args(args: &[String]) -> Result<CliCommand, String> {
    let Some(first) = args.first().map(String::as_str) else {
        return Ok(CliCommand::Help(HelpTopic::Root));
    };

    match first {
        "-h" | "--help" | "help" => Ok(CliCommand::Help(HelpTopic::Root)),
        "-V" | "--version" => Ok(CliCommand::Version),
        "doctor" => parse_doctor_args(&args[1..]),
        "mcad" => parse_mcad_args(&args[1..]),
        "ecad" => parse_ecad_args(&args[1..]),
        "blender" => parse_blender_args(&args[1..]),
        "dfm" => parse_dfm_args(&args[1..]),
        "mcp" => parse_mcp_args(&args[1..]),
        "serve" => parse_serve_args(&args[1..]),
        "ui" => parse_ui_args(&args[1..]),
        other => Err(format!(
            "unknown subcommand '{other}'. Expected 'doctor', 'mcad', 'ecad', 'blender', 'dfm', 'mcp', 'serve', or 'ui'"
        )),
    }
}

/// Parses `owo-maker doctor [--workspace <dir>] [--json]`.
fn parse_doctor_args(args: &[String]) -> Result<CliCommand, String> {
    let mut workspace = PathBuf::from(".");
    let mut json_output = false;
    let mut idx = 0;

    while idx < args.len() {
        match args[idx].as_str() {
            "--workspace" => {
                workspace = PathBuf::from(take_path_flag(args, &mut idx, "--workspace")?)
            }
            "--json" => json_output = true,
            "-h" | "--help" => return Ok(CliCommand::Help(HelpTopic::Doctor)),
            other => return Err(format!("unknown flag '{other}' for doctor")),
        }
        idx += 1;
    }

    Ok(CliCommand::Doctor {
        workspace,
        json_output,
    })
}

/// Parses `owo-maker mcad <build|inspect|clash> ...`.
fn parse_mcad_args(args: &[String]) -> Result<CliCommand, String> {
    let Some(sub) = args.first().map(String::as_str) else {
        return Ok(CliCommand::Help(HelpTopic::Mcad));
    };
    match sub {
        "-h" | "--help" | "help" => Ok(CliCommand::Help(HelpTopic::Mcad)),
        "build" => parse_mcad_build_args(&args[1..]),
        "inspect" => parse_mcad_inspect_args(&args[1..]),
        "clash" => parse_mcad_clash_args(&args[1..]),
        other => Err(format!(
            "unknown mcad action '{other}'. Expected 'build', 'inspect', or 'clash'"
        )),
    }
}

/// Parses `owo-maker mcad build --target <terminal|pad> --output-dir <dir> [--offline] [--timeout-secs <n>] [--workspace <dir>] [--read-only]`.
fn parse_mcad_build_args(args: &[String]) -> Result<CliCommand, String> {
    let mut target: Option<String> = None;
    let mut output_dir: Option<String> = None;
    let mut offline = false;
    let mut timeout_secs: Option<u64> = None;
    let mut workspace = PathBuf::from(".");
    let mut read_only = false;
    let mut idx = 0;

    while idx < args.len() {
        match args[idx].as_str() {
            "--target" => {
                let val = take_flag_value(args, &mut idx, "--target", true)?;
                if !matches!(val, "terminal" | "pad") {
                    return Err(format!(
                        "invalid --target '{val}' (expected 'terminal' or 'pad')"
                    ));
                }
                target = Some(val.to_owned());
            }
            "--output-dir" => output_dir = Some(take_path_flag(args, &mut idx, "--output-dir")?),
            "--offline" => offline = true,
            "--timeout-secs" => {
                let raw = take_flag_value(args, &mut idx, "--timeout-secs", true)?;
                timeout_secs = Some(parse_timeout_secs(raw)?);
            }
            "--workspace" => {
                workspace = PathBuf::from(take_path_flag(args, &mut idx, "--workspace")?)
            }
            "--read-only" => read_only = true,
            "-h" | "--help" => return Ok(CliCommand::Help(HelpTopic::Mcad)),
            other => return Err(format!("unknown flag '{other}' for mcad build")),
        }
        idx += 1;
    }

    let target = target.ok_or_else(|| "mcad build requires --target <terminal|pad>".to_owned())?;
    let output_dir =
        output_dir.ok_or_else(|| "mcad build requires --output-dir <dir>".to_owned())?;

    let mut payload = Map::new();
    payload.insert("target".to_owned(), Value::String(target));
    payload.insert("output_dir".to_owned(), Value::String(output_dir));
    if offline {
        payload.insert("offline".to_owned(), Value::Bool(true));
    }
    if let Some(secs) = timeout_secs {
        payload.insert("timeout_secs".to_owned(), Value::from(secs));
    }

    Ok(CliCommand::ToolCall {
        tool_name: "mcad_build",
        arguments: Value::Object(payload),
        workspace,
        read_only,
    })
}

/// Parses `owo-maker mcad inspect --step <path> [--timeout-secs <n>] [--workspace <dir>]`.
fn parse_mcad_inspect_args(args: &[String]) -> Result<CliCommand, String> {
    let mut step_path: Option<String> = None;
    let mut timeout_secs: Option<u64> = None;
    let mut workspace = PathBuf::from(".");
    let mut idx = 0;

    while idx < args.len() {
        match args[idx].as_str() {
            "--step" => step_path = Some(take_path_flag(args, &mut idx, "--step")?),
            "--timeout-secs" => {
                let raw = take_flag_value(args, &mut idx, "--timeout-secs", true)?;
                timeout_secs = Some(parse_timeout_secs(raw)?);
            }
            "--workspace" => {
                workspace = PathBuf::from(take_path_flag(args, &mut idx, "--workspace")?)
            }
            "-h" | "--help" => return Ok(CliCommand::Help(HelpTopic::Mcad)),
            other => return Err(format!("unknown flag '{other}' for mcad inspect")),
        }
        idx += 1;
    }

    let step_path = step_path.ok_or_else(|| "mcad inspect requires --step <path>".to_owned())?;
    let mut payload = Map::new();
    payload.insert("step_path".to_owned(), Value::String(step_path));
    if let Some(secs) = timeout_secs {
        payload.insert("timeout_secs".to_owned(), Value::from(secs));
    }

    Ok(CliCommand::ToolCall {
        tool_name: "mcad_inspect",
        arguments: Value::Object(payload),
        workspace,
        read_only: true,
    })
}

/// Parses `owo-maker mcad clash --step <path> --step <path>... [--tolerance-mm3 <f>] [--timeout-secs <n>] [--workspace <dir>]`.
fn parse_mcad_clash_args(args: &[String]) -> Result<CliCommand, String> {
    let mut step_paths: Vec<Value> = Vec::new();
    let mut tolerance_mm3: Option<f64> = None;
    let mut timeout_secs: Option<u64> = None;
    let mut workspace = PathBuf::from(".");
    let mut idx = 0;

    while idx < args.len() {
        match args[idx].as_str() {
            "--step" => step_paths.push(Value::String(take_path_flag(args, &mut idx, "--step")?)),
            "--tolerance-mm3" => {
                let raw = take_flag_value(args, &mut idx, "--tolerance-mm3", true)?;
                let parsed: f64 = raw.parse().map_err(|_| {
                    format!("invalid --tolerance-mm3 '{raw}' (expected non-negative number)")
                })?;
                if !parsed.is_finite() || parsed < 0.0 {
                    return Err("--tolerance-mm3 must be a finite number >= 0.0".to_owned());
                }
                tolerance_mm3 = Some(parsed);
            }
            "--timeout-secs" => {
                let raw = take_flag_value(args, &mut idx, "--timeout-secs", true)?;
                timeout_secs = Some(parse_timeout_secs(raw)?);
            }
            "--workspace" => {
                workspace = PathBuf::from(take_path_flag(args, &mut idx, "--workspace")?)
            }
            "-h" | "--help" => return Ok(CliCommand::Help(HelpTopic::Mcad)),
            other => return Err(format!("unknown flag '{other}' for mcad clash")),
        }
        idx += 1;
    }

    if step_paths.len() < 2 {
        return Err("mcad clash requires at least two --step <path> arguments".to_owned());
    }

    let mut payload = Map::new();
    payload.insert("clash_step_paths".to_owned(), Value::Array(step_paths));
    if let Some(tol) = tolerance_mm3 {
        payload.insert("tolerance_mm3".to_owned(), json!(tol));
    }
    if let Some(secs) = timeout_secs {
        payload.insert("timeout_secs".to_owned(), Value::from(secs));
    }

    Ok(CliCommand::ToolCall {
        tool_name: "mcad_inspect",
        arguments: Value::Object(payload),
        workspace,
        read_only: true,
    })
}

/// Parses `owo-maker ecad <inspect|erc|drc|export|route> ...`.
fn parse_ecad_args(args: &[String]) -> Result<CliCommand, String> {
    let Some(sub) = args.first().map(String::as_str) else {
        return Ok(CliCommand::Help(HelpTopic::Ecad));
    };
    match sub {
        "-h" | "--help" | "help" => Ok(CliCommand::Help(HelpTopic::Ecad)),
        "inspect" => parse_ecad_inspect_args(&args[1..]),
        "erc" => parse_ecad_erc_args(&args[1..]),
        "drc" => parse_ecad_drc_args(&args[1..]),
        "export" => parse_ecad_export_args(&args[1..]),
        "route" => parse_ecad_route_args(&args[1..]),
        other => Err(format!(
            "unknown ecad action '{other}'. Expected 'inspect', 'erc', 'drc', 'export', or 'route'"
        )),
    }
}

/// Parses `owo-maker ecad inspect [--target <name>] [--schematic <path>] [--pcb <path>] [--lint] [--workspace <dir>]`.
fn parse_ecad_inspect_args(args: &[String]) -> Result<CliCommand, String> {
    let mut payload = Map::new();
    let mut workspace = PathBuf::from(".");
    let mut idx = 0;

    while idx < args.len() {
        match args[idx].as_str() {
            "--target" => {
                let val = take_flag_value(args, &mut idx, "--target", true)?;
                payload.insert("target".to_owned(), Value::String(val.to_owned()));
            }
            "--schematic" | "--sch" => {
                payload.insert(
                    "sch_path".to_owned(),
                    Value::String(take_path_flag(args, &mut idx, "--schematic")?),
                );
            }
            "--pcb" => {
                payload.insert(
                    "pcb_path".to_owned(),
                    Value::String(take_path_flag(args, &mut idx, "--pcb")?),
                );
            }
            "--lint" => {
                payload.insert("run_linter".to_owned(), Value::Bool(true));
            }
            "--workspace" => {
                workspace = PathBuf::from(take_path_flag(args, &mut idx, "--workspace")?)
            }
            "-h" | "--help" => return Ok(CliCommand::Help(HelpTopic::Ecad)),
            other => return Err(format!("unknown flag '{other}' for ecad inspect")),
        }
        idx += 1;
    }

    Ok(CliCommand::ToolCall {
        tool_name: "ecad_inspect",
        arguments: Value::Object(payload),
        workspace,
        read_only: true,
    })
}

/// Parses `owo-maker ecad erc [--target <name>] [--schematic <path>] [--pcb <path>] [--suite <path>] [--no-erc] [--workspace <dir>]`.
fn parse_ecad_erc_args(args: &[String]) -> Result<CliCommand, String> {
    let mut payload = Map::new();
    let mut run_erc = true;
    let mut workspace = PathBuf::from(".");
    let mut idx = 0;

    while idx < args.len() {
        match args[idx].as_str() {
            "--target" => {
                let val = take_flag_value(args, &mut idx, "--target", true)?;
                payload.insert("target".to_owned(), Value::String(val.to_owned()));
            }
            "--schematic" | "--sch" => {
                payload.insert(
                    "sch_path".to_owned(),
                    Value::String(take_path_flag(args, &mut idx, "--schematic")?),
                );
            }
            "--pcb" => {
                payload.insert(
                    "pcb_path".to_owned(),
                    Value::String(take_path_flag(args, &mut idx, "--pcb")?),
                );
            }
            "--suite" => {
                payload.insert(
                    "connectivity_tests_path".to_owned(),
                    Value::String(take_path_flag(args, &mut idx, "--suite")?),
                );
            }
            "--no-erc" => run_erc = false,
            "--workspace" => {
                workspace = PathBuf::from(take_path_flag(args, &mut idx, "--workspace")?)
            }
            "-h" | "--help" => return Ok(CliCommand::Help(HelpTopic::Ecad)),
            other => return Err(format!("unknown flag '{other}' for ecad erc")),
        }
        idx += 1;
    }

    payload.insert("run_erc".to_owned(), Value::Bool(run_erc));

    Ok(CliCommand::ToolCall {
        tool_name: "ecad_test_connections",
        arguments: Value::Object(payload),
        workspace,
        read_only: true,
    })
}

/// Parses `owo-maker ecad drc [--target <name>] [--pcb <path>] [--schematic <path>] [--save-board] [--lint] [--workspace <dir>] [--read-only]`.
fn parse_ecad_drc_args(args: &[String]) -> Result<CliCommand, String> {
    let mut payload = Map::new();
    let mut workspace = PathBuf::from(".");
    let mut read_only = false;
    let mut idx = 0;

    while idx < args.len() {
        match args[idx].as_str() {
            "--target" => {
                let val = take_flag_value(args, &mut idx, "--target", true)?;
                payload.insert("target".to_owned(), Value::String(val.to_owned()));
            }
            "--pcb" => {
                payload.insert(
                    "pcb_path".to_owned(),
                    Value::String(take_path_flag(args, &mut idx, "--pcb")?),
                );
            }
            "--schematic" | "--sch" => {
                payload.insert(
                    "sch_path".to_owned(),
                    Value::String(take_path_flag(args, &mut idx, "--schematic")?),
                );
            }
            "--save-board" => {
                payload.insert("save_board".to_owned(), Value::Bool(true));
            }
            "--lint" => {
                payload.insert("run_linter".to_owned(), Value::Bool(true));
            }
            "--workspace" => {
                workspace = PathBuf::from(take_path_flag(args, &mut idx, "--workspace")?)
            }
            "--read-only" => read_only = true,
            "-h" | "--help" => return Ok(CliCommand::Help(HelpTopic::Ecad)),
            other => return Err(format!("unknown flag '{other}' for ecad drc")),
        }
        idx += 1;
    }

    Ok(CliCommand::ToolCall {
        tool_name: "ecad_check_drc",
        arguments: Value::Object(payload),
        workspace,
        read_only,
    })
}

/// Parses `owo-maker ecad export --pcb <path> --output-dir <dir> --format <kind>... [--schematic <path>] [--prefix <name>] [--json '{...}'] [--workspace <dir>] [--read-only]`.
fn parse_ecad_export_args(args: &[String]) -> Result<CliCommand, String> {
    let mut payload = Map::new();
    let mut formats: Vec<Value> = Vec::new();
    let mut workspace = PathBuf::from(".");
    let mut read_only = false;
    let mut idx = 0;

    while idx < args.len() {
        match args[idx].as_str() {
            "--json" => {
                let raw = take_flag_value(args, &mut idx, "--json", false)?;
                for (k, v) in parse_json_object(raw, "--json")? {
                    payload.insert(k, v);
                }
            }
            "--pcb" => {
                payload.insert(
                    "pcb_path".to_owned(),
                    Value::String(take_path_flag(args, &mut idx, "--pcb")?),
                );
            }
            "--schematic" | "--sch" => {
                payload.insert(
                    "sch_path".to_owned(),
                    Value::String(take_path_flag(args, &mut idx, "--schematic")?),
                );
            }
            "--output-dir" => {
                payload.insert(
                    "output_dir".to_owned(),
                    Value::String(take_path_flag(args, &mut idx, "--output-dir")?),
                );
            }
            "--prefix" => {
                let val = take_flag_value(args, &mut idx, "--prefix", true)?;
                payload.insert("prefix".to_owned(), Value::String(val.to_owned()));
            }
            "--format" | "--deliverable" => {
                let val = take_flag_value(args, &mut idx, "--format", true)?;
                formats.push(Value::String(val.to_owned()));
            }
            "--workspace" => {
                workspace = PathBuf::from(take_path_flag(args, &mut idx, "--workspace")?)
            }
            "--read-only" => read_only = true,
            "-h" | "--help" => return Ok(CliCommand::Help(HelpTopic::Ecad)),
            other => return Err(format!("unknown flag '{other}' for ecad export")),
        }
        idx += 1;
    }

    if !formats.is_empty() {
        match payload.get_mut("formats") {
            Some(Value::Array(existing)) => existing.extend(formats),
            Some(_) => {
                return Err(
                    "ecad export --json 'formats' field must be a JSON array when combined with --format"
                        .to_owned(),
                );
            }
            None => {
                payload.insert("formats".to_owned(), Value::Array(formats));
            }
        }
    }

    Ok(CliCommand::ToolCall {
        tool_name: "ecad_export",
        arguments: Value::Object(payload),
        workspace,
        read_only,
    })
}

/// Parses `owo-maker ecad route --layout <path> --output-dir <dir> [--existing-lock <path>] [--workspace <dir>] [--read-only]`.
fn parse_ecad_route_args(args: &[String]) -> Result<CliCommand, String> {
    let mut payload = Map::new();
    let mut workspace = PathBuf::from(".");
    let mut read_only = false;
    let mut idx = 0;

    while idx < args.len() {
        match args[idx].as_str() {
            "--layout" => {
                payload.insert(
                    "layout_toml_path".to_owned(),
                    Value::String(take_path_flag(args, &mut idx, "--layout")?),
                );
            }
            "--output-dir" => {
                payload.insert(
                    "output_dir".to_owned(),
                    Value::String(take_path_flag(args, &mut idx, "--output-dir")?),
                );
            }
            "--existing-lock" => {
                payload.insert(
                    "existing_lock_path".to_owned(),
                    Value::String(take_path_flag(args, &mut idx, "--existing-lock")?),
                );
            }
            "--workspace" => {
                workspace = PathBuf::from(take_path_flag(args, &mut idx, "--workspace")?)
            }
            "--read-only" => read_only = true,
            "-h" | "--help" => return Ok(CliCommand::Help(HelpTopic::Ecad)),
            other => return Err(format!("unknown flag '{other}' for ecad route")),
        }
        idx += 1;
    }

    if !payload.contains_key("layout_toml_path") {
        return Err("ecad route requires --layout <path>".to_owned());
    }
    if !payload.contains_key("output_dir") {
        return Err("ecad route requires --output-dir <dir>".to_owned());
    }

    Ok(CliCommand::ToolCall {
        tool_name: "ecad_route",
        arguments: Value::Object(payload),
        workspace,
        read_only,
    })
}

/// Parses `owo-maker blender <verify|render> ...`.
fn parse_blender_args(args: &[String]) -> Result<CliCommand, String> {
    let Some(sub) = args.first().map(String::as_str) else {
        return Ok(CliCommand::Help(HelpTopic::Blender));
    };
    match sub {
        "-h" | "--help" | "help" => Ok(CliCommand::Help(HelpTopic::Blender)),
        "verify" => parse_json_tool_args(&args[1..], "blender_verify", HelpTopic::Blender, true),
        "render" => parse_json_tool_args(&args[1..], "blender_render", HelpTopic::Blender, false),
        other => Err(format!(
            "unknown blender action '{other}'. Expected 'verify' or 'render'"
        )),
    }
}

/// Parses `owo-maker dfm <check|pcbway|bambu|gates> ...`.
fn parse_dfm_args(args: &[String]) -> Result<CliCommand, String> {
    let Some(sub) = args.first().map(String::as_str) else {
        return Ok(CliCommand::Help(HelpTopic::Dfm));
    };
    match sub {
        "-h" | "--help" | "help" => Ok(CliCommand::Help(HelpTopic::Dfm)),
        "check" => parse_dfm_check_args(&args[1..]),
        "pcbway" => parse_json_tool_args(&args[1..], "fab_pack_pcbway", HelpTopic::Dfm, false),
        "bambu" => parse_json_tool_args(&args[1..], "fab_pack_bambu", HelpTopic::Dfm, false),
        "gates" => parse_dfm_gates_args(&args[1..]),
        other => Err(format!(
            "unknown dfm action '{other}'. Expected 'check', 'pcbway', 'bambu', or 'gates'"
        )),
    }
}

/// Parses `owo-maker dfm check --profile <pcbway|jlcpcb|oshpark|generic> [--dir <path>] [--metrics <path>] [--workspace <dir>] [--config <path>] [--json]`.
fn parse_dfm_check_args(args: &[String]) -> Result<CliCommand, String> {
    let mut profile: Option<DfmProfile> = None;
    let mut workspace = PathBuf::from(".");
    let mut dir: Option<PathBuf> = None;
    let mut metrics_path: Option<PathBuf> = None;
    let mut config_path: Option<PathBuf> = None;
    let mut json_output = false;
    let mut idx = 0;

    while idx < args.len() {
        match args[idx].as_str() {
            "--profile" => {
                let val = take_flag_value(args, &mut idx, "--profile", true)?;
                profile = Some(DfmProfile::from_profile_str(val).map_err(|e| e.to_string())?);
            }
            "--dir" => {
                dir = Some(PathBuf::from(take_path_flag(args, &mut idx, "--dir")?));
            }
            "--metrics" => {
                metrics_path = Some(PathBuf::from(take_path_flag(args, &mut idx, "--metrics")?));
            }
            "--workspace" => {
                workspace = PathBuf::from(take_path_flag(args, &mut idx, "--workspace")?);
            }
            "--config" => {
                config_path = Some(PathBuf::from(take_path_flag(args, &mut idx, "--config")?));
            }
            "--json" => json_output = true,
            "-h" | "--help" => return Ok(CliCommand::Help(HelpTopic::Dfm)),
            other => return Err(format!("unknown flag '{other}' for dfm check")),
        }
        idx += 1;
    }

    let profile = profile
        .ok_or_else(|| "dfm check requires --profile <pcbway|jlcpcb|oshpark|generic>".to_owned())?;

    Ok(CliCommand::DfmCheck {
        profile,
        workspace,
        dir,
        metrics_path,
        config_path,
        json_output,
    })
}

/// Parses `owo-maker dfm gates [--gates <path>] [--mode <prototype|production>] [--workspace <dir>] [--json]`.
fn parse_dfm_gates_args(args: &[String]) -> Result<CliCommand, String> {
    let mut workspace = PathBuf::from(".");
    let mut gates_path: Option<PathBuf> = None;
    let mut mode = ReleaseMode::Prototype;
    let mut json_output = false;
    let mut idx = 0;

    while idx < args.len() {
        match args[idx].as_str() {
            "--gates" => {
                gates_path = Some(PathBuf::from(take_path_flag(args, &mut idx, "--gates")?));
            }
            "--mode" => {
                let val = take_flag_value(args, &mut idx, "--mode", true)?;
                mode = match val {
                    "prototype" => ReleaseMode::Prototype,
                    "production" => ReleaseMode::Production,
                    other => {
                        return Err(format!(
                            "invalid --mode '{other}' (expected 'prototype' or 'production')"
                        ));
                    }
                };
            }
            "--workspace" => {
                workspace = PathBuf::from(take_path_flag(args, &mut idx, "--workspace")?)
            }
            "--json" => json_output = true,
            "-h" | "--help" => return Ok(CliCommand::Help(HelpTopic::Dfm)),
            other => return Err(format!("unknown flag '{other}' for dfm gates")),
        }
        idx += 1;
    }

    Ok(CliCommand::DfmGates {
        workspace,
        gates_path,
        mode,
        json_output,
    })
}

/// Shared parser for JSON-payload subcommands (`blender verify|render`, `dfm pcbway|bambu`).
fn parse_json_tool_args(
    args: &[String],
    tool_name: &'static str,
    help_topic: HelpTopic,
    force_read_only: bool,
) -> Result<CliCommand, String> {
    let mut payload = Map::new();
    let mut saw_json = false;
    let mut timeout_secs: Option<u64> = None;
    let mut workspace = PathBuf::from(".");
    let mut read_only = force_read_only;
    let mut idx = 0;

    while idx < args.len() {
        match args[idx].as_str() {
            "--json" => {
                let raw = take_flag_value(args, &mut idx, "--json", false)?;
                for (k, v) in parse_json_object(raw, "--json")? {
                    payload.insert(k, v);
                }
                saw_json = true;
            }
            "--timeout-secs" if matches!(help_topic, HelpTopic::Blender) => {
                let raw = take_flag_value(args, &mut idx, "--timeout-secs", true)?;
                timeout_secs = Some(parse_timeout_secs(raw)?);
            }
            "--workspace" => {
                workspace = PathBuf::from(take_path_flag(args, &mut idx, "--workspace")?)
            }
            "--read-only" => read_only = true,
            "-h" | "--help" => return Ok(CliCommand::Help(help_topic)),
            other => return Err(format!("unknown flag '{other}' for {tool_name}")),
        }
        idx += 1;
    }

    if !saw_json {
        return Err(format!("{tool_name} requires --json '{{...}}'"));
    }
    if let Some(secs) = timeout_secs {
        payload.insert("timeout_secs".to_owned(), Value::from(secs));
    }

    Ok(CliCommand::ToolCall {
        tool_name,
        arguments: Value::Object(payload),
        workspace,
        read_only,
    })
}

/// Shared flags parsed by `owo-maker mcp` and `owo-maker serve`.
struct ServiceCliFlags {
    workspace: PathBuf,
    workspace_explicit: bool,
    policy_path: Option<PathBuf>,
    profile: Option<String>,
    socket_path: Option<PathBuf>,
    config_path: Option<PathBuf>,
    approvals_dir: Option<PathBuf>,
    read_only: bool,
}

/// Shared flag parser for `mcp` and `serve` subcommands.
fn parse_service_flags(
    args: &[String],
    subcommand: &str,
) -> Result<Option<ServiceCliFlags>, String> {
    let mut flags = ServiceCliFlags {
        workspace: PathBuf::from("."),
        workspace_explicit: false,
        policy_path: None,
        profile: None,
        socket_path: None,
        config_path: None,
        approvals_dir: None,
        read_only: false,
    };
    let mut idx = 0;

    while idx < args.len() {
        match args[idx].as_str() {
            "--workspace" => {
                flags.workspace = PathBuf::from(take_path_flag(args, &mut idx, "--workspace")?);
                flags.workspace_explicit = true;
            }
            "--policy" => {
                flags.policy_path = Some(PathBuf::from(take_path_flag(args, &mut idx, "--policy")?))
            }
            "--profile" => {
                let val = take_flag_value(args, &mut idx, "--profile", true)?;
                flags.profile = Some(val.to_owned());
            }
            "--socket" => {
                flags.socket_path = Some(PathBuf::from(take_path_flag(args, &mut idx, "--socket")?))
            }
            "--config" => {
                flags.config_path = Some(PathBuf::from(take_path_flag(args, &mut idx, "--config")?))
            }
            "--approvals-dir" => {
                flags.approvals_dir = Some(PathBuf::from(take_path_flag(
                    args,
                    &mut idx,
                    "--approvals-dir",
                )?))
            }
            "--read-only" => flags.read_only = true,
            "-h" | "--help" => return Ok(None),
            other => return Err(format!("unknown flag '{other}' for {subcommand}")),
        }
        idx += 1;
    }

    Ok(Some(flags))
}

/// Parses `owo-maker mcp [--workspace <dir>] [--policy <path>] [--profile <name>] [--socket <path>] [--config <path>] [--approvals-dir <dir>] [--read-only]`.
fn parse_mcp_args(args: &[String]) -> Result<CliCommand, String> {
    let Some(flags) = parse_service_flags(args, "mcp")? else {
        return Ok(CliCommand::Help(HelpTopic::Mcp));
    };
    if flags.socket_path.is_some()
        && (flags.read_only
            || flags.workspace_explicit
            || flags.policy_path.is_some()
            || flags.profile.is_some()
            || flags.config_path.is_some()
            || flags.approvals_dir.is_some())
    {
        return Err(
            "mcp --socket cannot be combined with local-only flags (--read-only, --workspace, --policy, --profile, --config, --approvals-dir); configure those on `owo-maker serve`"
                .to_owned(),
        );
    }
    Ok(CliCommand::Mcp {
        workspace: flags.workspace,
        policy_path: flags.policy_path,
        profile: flags.profile,
        socket_path: flags.socket_path,
        config_path: flags.config_path,
        approvals_dir: flags.approvals_dir,
        read_only: flags.read_only,
    })
}

/// Parses `owo-maker serve [--workspace <dir>] [--socket <path>] [--policy <path>] [--profile <name>] [--config <path>] [--approvals-dir <dir>] [--read-only] [--launchd] [--idle-timeout-secs <N>] [--owod-socket <path>]`.
fn parse_serve_args(args: &[String]) -> Result<CliCommand, String> {
    let mut workspace = PathBuf::from(".");
    let mut socket_path: Option<PathBuf> = None;
    let mut policy_path: Option<PathBuf> = None;
    let mut profile: Option<String> = None;
    let mut config_path: Option<PathBuf> = None;
    let mut approvals_dir: Option<PathBuf> = None;
    let mut read_only = false;
    let mut launchd = false;
    let mut idle_timeout_secs: Option<u64> = None;
    let mut owod_socket_path: Option<PathBuf> = None;
    let mut idx = 0;

    while idx < args.len() {
        match args[idx].as_str() {
            "--workspace" => {
                workspace = PathBuf::from(take_path_flag(args, &mut idx, "--workspace")?)
            }
            "--policy" => {
                policy_path = Some(PathBuf::from(take_path_flag(args, &mut idx, "--policy")?))
            }
            "--profile" => {
                let val = take_flag_value(args, &mut idx, "--profile", true)?;
                profile = Some(val.to_owned());
            }
            "--socket" => {
                socket_path = Some(PathBuf::from(take_path_flag(args, &mut idx, "--socket")?))
            }
            "--config" => {
                config_path = Some(PathBuf::from(take_path_flag(args, &mut idx, "--config")?))
            }
            "--approvals-dir" => {
                approvals_dir = Some(PathBuf::from(take_path_flag(
                    args,
                    &mut idx,
                    "--approvals-dir",
                )?))
            }
            "--read-only" => read_only = true,
            "--launchd" => launchd = true,
            "--idle-timeout-secs" => {
                let raw = take_flag_value(args, &mut idx, "--idle-timeout-secs", true)?;
                let secs: u64 = raw.parse().map_err(|_| {
                    format!("invalid --idle-timeout-secs '{raw}' (expected positive integer)")
                })?;
                if secs == 0 || secs > MAX_TIMEOUT_SECS {
                    return Err(format!(
                        "--idle-timeout-secs must be between 1 and {MAX_TIMEOUT_SECS}"
                    ));
                }
                idle_timeout_secs = Some(secs);
            }
            "--owod-socket" => {
                owod_socket_path = Some(PathBuf::from(take_path_flag(
                    args,
                    &mut idx,
                    "--owod-socket",
                )?))
            }
            "-h" | "--help" => return Ok(CliCommand::Help(HelpTopic::Serve)),
            other => return Err(format!("unknown flag '{other}' for serve")),
        }
        idx += 1;
    }

    if launchd && socket_path.is_some() {
        return Err(
            "serve --launchd cannot be combined with --socket (launchd owns OwoMakerControlSocket)"
                .to_owned(),
        );
    }
    if launchd && idle_timeout_secs.is_none() {
        idle_timeout_secs = Some(120);
    }

    Ok(CliCommand::Serve {
        workspace,
        socket_path,
        policy_path,
        profile,
        config_path,
        approvals_dir,
        read_only,
        launchd,
        idle_timeout_secs,
        owod_socket_path,
    })
}

/// Parses `owo-maker ui [--path <subpath>] [--browser] [--detach] [--json] [--no-open]`.
fn parse_ui_args(args: &[String]) -> Result<CliCommand, String> {
    let mut subpath: Option<String> = None;
    let mut browser = false;
    let mut detach = false;
    let mut json_output = false;
    let mut no_open = false;
    let mut idx = 0;

    while idx < args.len() {
        match args[idx].as_str() {
            "--path" => {
                let raw = take_flag_value(args, &mut idx, "--path", true)?;
                if !UI_CANONICAL_SUBPATHS.contains(&raw) {
                    return Err(format!(
                        "invalid --path '{raw}' (expected one of 'health', 'runs', 'config', 'approvals')"
                    ));
                }
                subpath = Some(raw.to_owned());
            }
            "--browser" => browser = true,
            "--detach" => detach = true,
            "--json" => json_output = true,
            "--no-open" => no_open = true,
            "-h" | "--help" => return Ok(CliCommand::Help(HelpTopic::Ui)),
            other => return Err(format!("unknown flag '{other}' for ui")),
        }
        idx += 1;
    }

    Ok(CliCommand::Ui {
        subpath,
        browser,
        detach,
        json_output,
        no_open,
    })
}

/// Builds the exact argv array passed to `owo` for `owo ui maker[/<path>]` (zero shell interpolation).
#[must_use]
pub fn build_owo_ui_argv(
    subpath: Option<&str>,
    browser: bool,
    detach: bool,
    json_output: bool,
    no_open: bool,
) -> Vec<String> {
    let target = match subpath {
        Some(path) if !path.is_empty() => format!("{UI_SURFACE_ID}/{path}"),
        _ => UI_SURFACE_ID.to_owned(),
    };
    let mut argv = vec!["ui".to_owned(), target];
    if browser {
        argv.push("--browser".to_owned());
    }
    if detach {
        argv.push("--detach".to_owned());
    }
    if json_output {
        argv.push("--json".to_owned());
    }
    if no_open {
        argv.push("--no-open".to_owned());
    }
    argv
}

/// Executes the parsed CLI command using live FreeCAD probing and returns a POSIX exit code.
pub fn run_cli<R: BufRead, W: Write, E: Write, B: CadToolBackend + Sync>(
    args: &[String],
    reader: R,
    writer: W,
    err_writer: E,
    backend: &B,
) -> i32 {
    run_cli_with_probes(args, reader, writer, err_writer, backend, probe_freecad)
}

/// Executes the parsed CLI command with an injectable FreeCAD probe seam for deterministic testing.
pub fn run_cli_with_probes<R, W, E, B, F>(
    args: &[String],
    reader: R,
    mut writer: W,
    mut err_writer: E,
    backend: &B,
    freecad_probe: F,
) -> i32
where
    R: BufRead,
    W: Write,
    E: Write,
    B: CadToolBackend + Sync,
    F: FnOnce() -> FreecadStatus,
{
    let command = match parse_cli_args(args) {
        Ok(cmd) => cmd,
        Err(msg) => {
            let _ = writeln!(err_writer, "error: {msg}");
            return 2;
        }
    };

    match command {
        CliCommand::Help(topic) => {
            if write!(writer, "{}", usage_text(topic)).is_ok() && writer.flush().is_ok() {
                0
            } else {
                1
            }
        }
        CliCommand::Version => {
            if writeln!(writer, "{BINARY_NAME} {}", env!("CARGO_PKG_VERSION")).is_ok()
                && writer.flush().is_ok()
            {
                0
            } else {
                1
            }
        }
        CliCommand::Doctor {
            workspace,
            json_output,
        } => {
            let config = ServerConfig::new(workspace, true);
            match dispatch_tool_call(backend, &config, "cad_status", &json!({})) {
                DispatchOutcome::Success(cad_status) => {
                    let freecad = freecad_probe();
                    let payload = build_doctor_payload(cad_status, &freecad);
                    if json_output {
                        write_pretty_json(&mut writer, &payload)
                    } else if write_human_doctor(&mut writer, &payload).is_ok() {
                        0
                    } else {
                        1
                    }
                }
                other => emit_dispatch_outcome(other, &mut writer, &mut err_writer),
            }
        }
        CliCommand::ToolCall {
            tool_name,
            arguments,
            workspace,
            read_only,
        } => {
            let config = ServerConfig::new(workspace, read_only);
            let outcome = dispatch_tool_call(backend, &config, tool_name, &arguments);
            emit_dispatch_outcome(outcome, &mut writer, &mut err_writer)
        }
        CliCommand::DfmGates {
            workspace,
            gates_path,
            mode,
            json_output,
        } => run_dfm_gates(
            &workspace,
            gates_path.as_deref(),
            mode,
            json_output,
            &mut writer,
            &mut err_writer,
        ),
        CliCommand::DfmCheck {
            profile,
            workspace,
            dir,
            metrics_path,
            config_path,
            json_output,
        } => run_dfm_check_cli(
            profile,
            &workspace,
            dir.as_deref(),
            metrics_path.as_deref(),
            config_path.as_deref(),
            json_output,
            &mut writer,
            &mut err_writer,
        ),
        CliCommand::Mcp {
            workspace,
            policy_path,
            profile,
            socket_path,
            config_path,
            approvals_dir,
            read_only,
        } => {
            if let Some(sock) = socket_path {
                return match run_maker_mcp_socket_bridge(
                    reader,
                    writer,
                    &mut err_writer,
                    &sock,
                    DEFAULT_CONNECTION_IO_TIMEOUT,
                ) {
                    Ok(()) => 0,
                    Err(err) => {
                        let _ = writeln!(err_writer, "error: mcp socket bridge failed: {err}");
                        1
                    }
                };
            }
            let service_cfg = build_maker_service_config(
                workspace,
                policy_path,
                profile,
                config_path,
                approvals_dir,
                read_only,
            );
            let service = MakerService::new(BorrowedBackend(backend), service_cfg);
            match run_maker_mcp_stdio(reader, writer, &mut err_writer, &service) {
                Ok(()) => 0,
                Err(err) => {
                    let _ = writeln!(err_writer, "error: mcp stdio bridge failed: {err}");
                    1
                }
            }
        }
        CliCommand::Serve {
            workspace,
            socket_path,
            policy_path,
            profile,
            config_path,
            approvals_dir,
            read_only,
            launchd,
            idle_timeout_secs,
            owod_socket_path,
        } => {
            let listener = if launchd {
                match ControlSocketListener::adopt_launchd(LAUNCHD_CONTROL_SOCKET_NAME) {
                    Ok(l) => l,
                    Err(err) => {
                        let _ = writeln!(
                            err_writer,
                            "error: failed adopting launchd socket '{LAUNCHD_CONTROL_SOCKET_NAME}': {err}"
                        );
                        return 1;
                    }
                }
            } else {
                let sock = match socket_path {
                    Some(path) => path,
                    None => match default_control_socket_path() {
                        Ok(path) => path,
                        Err(err) => {
                            let _ = writeln!(err_writer, "error: {err}");
                            return 1;
                        }
                    },
                };
                match ControlSocketListener::bind_self_bound(&sock) {
                    Ok(l) => l,
                    Err(err) => {
                        let _ = writeln!(err_writer, "error: failed binding control.sock: {err}");
                        return 1;
                    }
                }
            };

            let service_cfg = build_maker_service_config(
                workspace,
                policy_path,
                profile,
                config_path,
                approvals_dir,
                read_only,
            );
            let maker_config_path = service_cfg.maker_config_path.clone();
            let approvals_dir_opt = (!service_cfg.approvals_dir.as_os_str().is_empty())
                .then(|| service_cfg.approvals_dir.clone());
            let service = MakerService::new(BorrowedBackend(backend), service_cfg);
            let gate = ConnectionGate::new(MAX_CONNECTIONS);
            let ctl_state = Arc::new(CtlDaemonState::new());

            let resolved_owod = owod_socket_path.or_else(|| resolve_socket_path().ok());
            let direct_socket = listener.path().map(Path::to_path_buf);

            if let Some(path) = listener.path() {
                let _ = writeln!(
                    err_writer,
                    "owo-maker serve: listening on {}",
                    path.display()
                );
            } else {
                let _ = writeln!(
                    err_writer,
                    "owo-maker serve: adopted launchd socket '{LAUNCHD_CONTROL_SOCKET_NAME}'"
                );
            }

            let idle_limit = idle_timeout_secs.map(Duration::from_secs);

            std::thread::scope(|scope| {
                if let Some(owod_path) = resolved_owod {
                    let ctl_cfg = CtlDaemonConfig::new(owod_path, direct_socket, approvals_dir_opt);
                    let svc_ref = &service;
                    let state_ref = Arc::clone(&ctl_state);
                    scope.spawn(move || {
                        run_ctl_reconnect_loop_ref(svc_ref, ctl_cfg, state_ref);
                    });
                }

                {
                    let watcher_state = Arc::clone(&ctl_state);
                    scope.spawn(move || {
                        run_local_config_watcher(maker_config_path, watcher_state);
                    });
                }

                let poll_step = Duration::from_millis(200);
                while !ctl_state.is_shutdown_requested() {
                    if let Some(limit) = idle_limit
                        && gate.active_count() == 0
                        && !service.active_jobs().is_busy()
                        && ctl_state.idle_duration() >= limit
                    {
                        let _ = writeln!(
                            err_writer,
                            "owo-maker serve: idle timeout ({}s) elapsed; exiting cleanly",
                            limit.as_secs()
                        );
                        ctl_state.request_shutdown();
                        break;
                    }

                    let ready =
                        match wait_ready(listener.as_raw_fd(), PollInterest::Readable, poll_step) {
                            Ok(r) => r,
                            Err(err) => {
                                let _ = writeln!(
                                    err_writer,
                                    "owo-maker serve: listener poll error: {err}"
                                );
                                continue;
                            }
                        };
                    if !ready.readable {
                        continue;
                    }

                    loop {
                        match listener.try_accept_verified() {
                            Ok(Some((stream, peer))) => {
                                ctl_state.touch_activity();
                                let Some(permit) = gate.try_enter() else {
                                    let _ = writeln!(
                                        err_writer,
                                        "owo-maker serve: refused peer pid={:?} (connection limit reached)",
                                        peer.pid
                                    );
                                    continue;
                                };
                                let _ =
                                    stream.set_read_timeout(Some(DEFAULT_CONNECTION_IO_TIMEOUT));
                                let _ =
                                    stream.set_write_timeout(Some(DEFAULT_CONNECTION_IO_TIMEOUT));
                                let svc_ref = &service;
                                let conn_state = Arc::clone(&ctl_state);
                                scope.spawn(move || {
                                    let _permit = permit;
                                    let on_activity = || conn_state.touch_activity();
                                    let _ = serve_rpc_connection_with_shutdown(
                                        stream,
                                        &peer,
                                        svc_ref,
                                        conn_state.shutdown_flag(),
                                        Some(&on_activity),
                                    );
                                });
                            }
                            Ok(None) => break,
                            Err(err) => {
                                let _ =
                                    writeln!(err_writer, "owo-maker serve: peer rejected: {err}");
                                break;
                            }
                        }
                    }
                }

                ctl_state.request_shutdown();
            });
            0
        }
        CliCommand::Ui {
            subpath,
            browser,
            detach,
            json_output,
            no_open,
        } => {
            let argv = build_owo_ui_argv(subpath.as_deref(), browser, detach, json_output, no_open);
            match Command::new("owo").args(&argv).status() {
                Ok(status) => status.code().unwrap_or(1),
                Err(err) if err.kind() == ErrorKind::NotFound => {
                    let _ = writeln!(
                        err_writer,
                        "error: `owo` launcher not found in PATH; install owo-control via `brew install OwO-Workshop/tap/owo` (product-private UI transports are forbidden)"
                    );
                    1
                }
                Err(err) => {
                    let _ = writeln!(err_writer, "error: failed launching `owo ui maker`: {err}");
                    1
                }
            }
        }
    }
}

/// Checks whether a canonicalized path targets a forbidden shared system temp root.
fn is_forbidden_temp_path(path: &Path) -> bool {
    FORBIDDEN_TEMP_ROOTS
        .iter()
        .any(|forbidden| path.starts_with(Path::new(forbidden)))
}

/// Evaluates `release-gates.toml` offline via the shared `owo-maker-ipc` evaluator.
fn run_dfm_gates<W: Write, E: Write>(
    workspace: &Path,
    explicit_path: Option<&Path>,
    mode: ReleaseMode,
    json_output: bool,
    writer: &mut W,
    err_writer: &mut E,
) -> i32 {
    let report = run_dfm_gates_report(workspace, explicit_path, mode, false);
    if !report.passed {
        if json_output {
            let _ = write_pretty_json(writer, &report.payload);
        } else {
            let msg = report
                .error
                .as_deref()
                .unwrap_or("release gates evaluation failed");
            let _ = writeln!(err_writer, "error: {msg}");
        }
        return 1;
    }

    if json_output {
        write_pretty_json(writer, &report.payload)
    } else {
        let status = if report.all_blocking_gates_closed {
            "PASS"
        } else {
            "PROTOTYPE-HOLD"
        };
        if writeln!(
            writer,
            "dfm gates [{status}] mode={} path={} open_blocking={}",
            report.mode_label,
            report.gates_path.display(),
            report.open_blocking_count
        )
        .is_ok()
            && writer.flush().is_ok()
        {
            0
        } else {
            1
        }
    }
}

/// Emits a `dfm check` runtime/config error in either JSON or plain stderr form.
fn emit_dfm_check_error<W: Write, E: Write>(
    profile: DfmProfile,
    err_msg: &str,
    json_output: bool,
    writer: &mut W,
    err_writer: &mut E,
) -> i32 {
    if json_output {
        let payload = json!({
            "local_only": true,
            "allow_cloud_upload": false,
            "profile": profile.as_str(),
            "passed": false,
            "error": err_msg,
        });
        let _ = write_pretty_json(writer, &payload);
    } else {
        let _ = writeln!(err_writer, "error: {err_msg}");
    }
    1
}

/// Resolves and confines a `dfm check` directory or metrics path against `workspace` and `/tmp`.
fn resolve_confined_dfm_path(
    workspace: &Path,
    explicit_path: Option<&Path>,
    is_dir: bool,
) -> Result<PathBuf, String> {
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

    let Some(path) = explicit_path else {
        return Ok(canonical_workspace);
    };

    let (candidate, confine_to_workspace) = if path.is_absolute() {
        (path.to_path_buf(), false)
    } else {
        (canonical_workspace.join(path), true)
    };

    if is_dir {
        let meta = fs::symlink_metadata(&candidate).map_err(|err| {
            format!(
                "failed to inspect target directory `{}`: {err}",
                candidate.display()
            )
        })?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "target directory `{}` must not be a symlink",
                candidate.display()
            ));
        }
        let canonical = fs::canonicalize(&candidate).map_err(|err| {
            format!(
                "failed to canonicalize target directory `{}`: {err}",
                candidate.display()
            )
        })?;
        if is_forbidden_temp_path(&canonical) {
            return Err(format!(
                "target directory `{}` resolves inside forbidden shared temp root",
                canonical.display()
            ));
        }
        if confine_to_workspace && !canonical.starts_with(&canonical_workspace) {
            return Err(format!(
                "target directory `{}` escapes workspace `{}` via symlink",
                candidate.display(),
                canonical_workspace.display()
            ));
        }
        return Ok(canonical);
    }

    let Some(parent) = candidate.parent() else {
        return Err(format!(
            "metrics path `{}` has no parent directory",
            candidate.display()
        ));
    };
    let Some(file_name) = candidate.file_name() else {
        return Err(format!(
            "metrics path `{}` has no file name",
            candidate.display()
        ));
    };
    let canonical_parent = fs::canonicalize(parent).map_err(|err| {
        format!(
            "failed to canonicalize metrics directory `{}`: {err}",
            parent.display()
        )
    })?;
    if is_forbidden_temp_path(&canonical_parent) {
        return Err(format!(
            "metrics path `{}` resolves inside forbidden shared temp root",
            canonical_parent.display()
        ));
    }
    if confine_to_workspace && !canonical_parent.starts_with(&canonical_workspace) {
        return Err(format!(
            "metrics path `{}` escapes workspace `{}` via symlink",
            candidate.display(),
            canonical_workspace.display()
        ));
    }
    Ok(canonical_parent.join(file_name))
}

/// Runs deterministic offline DFM rule profile verification via `owo-fab-pack`.
#[allow(clippy::too_many_arguments)]
fn run_dfm_check_cli<W: Write, E: Write>(
    profile: DfmProfile,
    workspace: &Path,
    dir: Option<&Path>,
    metrics_path: Option<&Path>,
    config_path: Option<&Path>,
    json_output: bool,
    writer: &mut W,
    err_writer: &mut E,
) -> i32 {
    let maker_cfg = match config_path {
        Some(explicit) => match load_from_path(explicit) {
            Ok(cfg) => cfg,
            Err(err) => {
                return emit_dfm_check_error(
                    profile,
                    &format!("failed loading maker.toml fail-closed: {err}"),
                    json_output,
                    writer,
                    err_writer,
                );
            }
        },
        None => match default_config_path() {
            Ok(default_path) => match load_from_path(&default_path) {
                Ok(cfg) => cfg,
                Err(MakerConfigError::NotFound { .. }) => MakerConfig::default(),
                Err(err) => {
                    return emit_dfm_check_error(
                        profile,
                        &format!("failed loading maker.toml fail-closed: {err}"),
                        json_output,
                        writer,
                        err_writer,
                    );
                }
            },
            Err(err) => {
                return emit_dfm_check_error(
                    profile,
                    &format!("failed resolving default maker.toml path fail-closed: {err}"),
                    json_output,
                    writer,
                    err_writer,
                );
            }
        },
    };

    if !maker_cfg.local_only || maker_cfg.dfm.allow_cloud_upload {
        return emit_dfm_check_error(
            profile,
            "ADR-0014 invariant requires local_only = true and dfm.allow_cloud_upload = false",
            json_output,
            writer,
            err_writer,
        );
    }
    if !maker_cfg.dfm.enabled {
        return emit_dfm_check_error(
            profile,
            "offline DFM checks are disabled in maker.toml (dfm.enabled = false)",
            json_output,
            writer,
            err_writer,
        );
    }

    let resolved_dir = match resolve_confined_dfm_path(workspace, dir, true) {
        Ok(path) => path,
        Err(err) => {
            return emit_dfm_check_error(profile, &err, json_output, writer, err_writer);
        }
    };
    let resolved_metrics = match metrics_path {
        Some(path) => match resolve_confined_dfm_path(workspace, Some(path), false) {
            Ok(p) => Some(p),
            Err(err) => {
                return emit_dfm_check_error(profile, &err, json_output, writer, err_writer);
            }
        },
        None => None,
    };

    let mut request = DfmCheckRequest::new(profile, resolved_dir);
    request.metrics_path = resolved_metrics;

    match run_dfm_check(&request) {
        Ok(report) => {
            if json_output {
                let payload = match serde_json::to_value(&report) {
                    Ok(v) => v,
                    Err(err) => {
                        return emit_dfm_check_error(
                            profile,
                            &format!("failed serializing DFM report: {err}"),
                            json_output,
                            writer,
                            err_writer,
                        );
                    }
                };
                let write_code = write_pretty_json(writer, &payload);
                if write_code != 0 {
                    1
                } else if report.passed {
                    0
                } else {
                    1
                }
            } else {
                let status = if report.passed { "PASS" } else { "FAIL" };
                let total = report.passed_rules + report.failed_rules;
                if writeln!(
                    writer,
                    "dfm check [{status}] profile={} passed={}/{total} dir={}",
                    report.profile, report.passed_rules, report.target_dir
                )
                .is_err()
                {
                    return 1;
                }
                for rule in &report.rules {
                    if rule.status == DfmRuleStatus::Fail
                        && writeln!(writer, "  FAIL {}: {}", rule.id, rule.detail).is_err()
                    {
                        return 1;
                    }
                }
                if writer.flush().is_err() {
                    return 1;
                }
                if report.passed { 0 } else { 1 }
            }
        }
        Err(err) => {
            emit_dfm_check_error(profile, &err.to_string(), json_output, writer, err_writer)
        }
    }
}

/// Emits a [`DispatchOutcome`] as pretty-printed JSON or stderr error and returns a POSIX exit code.
fn emit_dispatch_outcome<W: Write, E: Write>(
    outcome: DispatchOutcome,
    writer: &mut W,
    err_writer: &mut E,
) -> i32 {
    match outcome {
        DispatchOutcome::Success(payload) => write_pretty_json(writer, &payload),
        DispatchOutcome::DomainError(err) => {
            let payload = serde_json::to_value(&err).unwrap_or_else(
                |_| json!({ "error_code": err.error_code, "message": err.message }),
            );
            let _ = write_pretty_json(writer, &payload);
            1
        }
        DispatchOutcome::InvalidParams(msg) => {
            let _ = writeln!(err_writer, "error: {msg}");
            2
        }
    }
}

/// Serializes `payload` as pretty-printed JSON to `writer`, returning exit code `0` or `1`.
fn write_pretty_json<W: Write>(writer: &mut W, payload: &Value) -> i32 {
    match serde_json::to_string_pretty(payload) {
        Ok(rendered) => {
            if writeln!(writer, "{rendered}").is_ok() && writer.flush().is_ok() {
                0
            } else {
                1
            }
        }
        Err(_) => 1,
    }
}

/// Returns concise usage help text for `topic`.
#[must_use]
pub fn usage_text(topic: HelpTopic) -> &'static str {
    match topic {
        HelpTopic::Root => {
            "owo-maker — Apple Silicon zero-network CAD, ECAD, Blender, and offline DFM CLI (ADR-0014)\n\n\
USAGE:\n  \
  owo-maker doctor [--workspace <dir>] [--json]\n  \
  owo-maker mcad <build|inspect|clash> [options]\n  \
  owo-maker ecad <inspect|erc|drc|export|route> [options]\n  \
  owo-maker blender <verify|render> [options]\n  \
  owo-maker dfm <check|pcbway|bambu|gates> [options]\n  \
  owo-maker mcp [--workspace <dir>] [--policy <path>] [--profile <name>] [--socket <path>] [--read-only]\n  \
  owo-maker serve [--workspace <dir>] [--socket <path>] [--launchd] [--idle-timeout-secs <n>] [--owod-socket <path>] [--policy <path>] [--profile <name>] [--read-only]\n  \
  owo-maker ui [--path <subpath>] [--browser] [--detach] [--json] [--no-open]\n  \
  owo-maker --help | --version\n"
        }
        HelpTopic::Doctor => {
            "owo-maker doctor — Verify local Apple Silicon FOSS toolchains without network calls\n\n\
USAGE:\n  \
  owo-maker doctor [--workspace <dir>] [--json]\n"
        }
        HelpTopic::Mcad => {
            "owo-maker mcad — Offline build123d / OpenCASCADE B-Rep builds, STEP inspection, and interference checks\n\n\
USAGE:\n  \
  owo-maker mcad build --target <terminal|pad> --output-dir <dir> [--offline] [--timeout-secs <n>] [--workspace <dir>] [--read-only]\n  \
  owo-maker mcad inspect --step <path> [--timeout-secs <n>] [--workspace <dir>]\n  \
  owo-maker mcad clash --step <path> --step <path>... [--tolerance-mm3 <f>] [--timeout-secs <n>] [--workspace <dir>]\n"
        }
        HelpTopic::Ecad => {
            "owo-maker ecad — Offline KiCad 10 ERC/DRC, schematic/PCB inspection, routing, and CAM exports\n\n\
USAGE:\n  \
  owo-maker ecad inspect [--target <name>] [--schematic <path>] [--pcb <path>] [--lint] [--workspace <dir>]\n  \
  owo-maker ecad erc [--target <name>] [--schematic <path>] [--pcb <path>] [--suite <path>] [--no-erc] [--workspace <dir>]\n  \
  owo-maker ecad drc [--target <name>] [--pcb <path>] [--schematic <path>] [--save-board] [--lint] [--workspace <dir>] [--read-only]\n  \
  owo-maker ecad export --pcb <path> --output-dir <dir> --format <kind>... [--schematic <path>] [--prefix <name>] [--json '{...}'] [--workspace <dir>] [--read-only]\n  \
  owo-maker ecad route --layout <path> --output-dir <dir> [--existing-lock <path>] [--workspace <dir>] [--read-only]\n"
        }
        HelpTopic::Blender => {
            "owo-maker blender — Headless Blender 5.2 LTS Metal GPU BVH audits, 4K renders, and .glb Digital Twins\n\n\
USAGE:\n  \
  owo-maker blender verify --json '{...}' [--timeout-secs <n>] [--workspace <dir>]\n  \
  owo-maker blender render --json '{...}' [--timeout-secs <n>] [--workspace <dir>] [--read-only]\n"
        }
        HelpTopic::Dfm => {
            "owo-maker dfm — Offline DFM verification and fabrication bundle packaging (zero cloud uploads)\n\n\
USAGE:\n  \
  owo-maker dfm check --profile <pcbway|jlcpcb|oshpark|generic> [--dir <path>] [--metrics <path>] [--workspace <dir>] [--config <path>] [--json]\n  \
  owo-maker dfm pcbway --json '{...}' [--workspace <dir>] [--read-only]\n  \
  owo-maker dfm bambu --json '{...}' [--workspace <dir>] [--read-only]\n  \
  owo-maker dfm gates [--gates <path>] [--mode <prototype|production>] [--workspace <dir>] [--json]\n"
        }
        HelpTopic::Mcp => {
            "owo-maker mcp — Zero-network Pillar 5 JSON-RPC 2.0 stdio MCP bridge (owo_maker_*)\n\n\
USAGE:\n  \
  owo-maker mcp [--workspace <dir>] [--policy <path>] [--profile <name>] [--socket <path>] [--config <path>] [--approvals-dir <dir>] [--read-only]\n"
        }
        HelpTopic::Serve => {
            "owo-maker serve — Serve Pillar 5 owo_maker_* Service RPC v1 over 0600 AF_UNIX control.sock and connect to owod.sock (owo-ctl/v1)\n\n\
USAGE:\n  \
  owo-maker serve [--workspace <dir>] [--socket <path>] [--launchd] [--idle-timeout-secs <n>] [--owod-socket <path>] [--policy <path>] [--profile <name>] [--config <path>] [--approvals-dir <dir>] [--read-only]\n"
        }
        HelpTopic::Ui => {
            "owo-maker ui — Launch the local OwO Maker WebView via owo-control (OwO Mux owo-ui:// or loopback browser)\n\n\
USAGE:\n  \
  owo-maker ui [--path <health|runs|config|approvals>] [--browser] [--detach] [--json] [--no-open]\n"
        }
    }
}

/// Thin borrowed wrapper so [`MakerService`] can wrap `&B` without requiring ownership.
struct BorrowedBackend<'a, B: CadToolBackend>(&'a B);

impl<B: CadToolBackend> CadToolBackend for BorrowedBackend<'_, B> {
    fn call_tool(
        &self,
        tool_name: &str,
        arguments: &Value,
        config: &ServerConfig,
    ) -> Result<Value, ToolDomainError> {
        self.0.call_tool(tool_name, arguments, config)
    }
}

/// Resolves [`MakerServiceConfig`] from explicit CLI overrides or canonical OwO paths.
/// Any unresolvable default path falls back to an empty path so `mcp-policy.toml` fails closed to `Off`.
fn build_maker_service_config(
    workspace: PathBuf,
    policy_path: Option<PathBuf>,
    profile: Option<String>,
    config_path: Option<PathBuf>,
    approvals_dir: Option<PathBuf>,
    read_only: bool,
) -> MakerServiceConfig {
    let resolved_policy = policy_path.unwrap_or_else(|| default_policy_path().unwrap_or_default());
    let resolved_config = config_path.unwrap_or_else(|| default_config_path().unwrap_or_default());
    let resolved_approvals =
        approvals_dir.unwrap_or_else(|| default_approvals_dir().unwrap_or_default());
    let mut cfg = MakerServiceConfig::new(
        workspace,
        resolved_policy,
        resolved_config,
        resolved_approvals,
    );
    cfg.profile = profile;
    cfg.force_read_only = read_only;
    cfg
}

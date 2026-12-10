//! Zero-dependency daemon argument parser and runner for `libexec/owo-maker`.

use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use owo_cad_mcp::CadToolBackend;
use owo_maker_config::default_config_path;
use owo_maker_ipc::{
    BINARY_NAME, ConnectionGate, ControlSocketListener, CtlDaemonConfig, CtlDaemonState,
    DEFAULT_CONNECTION_IO_TIMEOUT, LAUNCHD_CONTROL_SOCKET_NAME, LogLevel, MAX_CONNECTIONS,
    MakerService, MakerServiceConfig, PollInterest, default_approvals_dir,
    default_control_socket_path, default_policy_path, emit_daemon_lifecycle_log, init_maker_logger,
    resolve_owo_config_path, resolve_socket_path, run_ctl_reconnect_loop_ref,
    run_local_config_watcher, serve_rpc_connection_with_shutdown, wait_ready,
};

/// Forbidden shared system temp roots rejected fail-closed (`ADR-0014` / `ADR-0015`).
const FORBIDDEN_TEMP_ROOTS: [&str; 2] = ["/tmp", "/private/tmp"];

/// Upper bound for `--idle-timeout-secs` so timeouts stay strictly bounded (`security.md`).
const MAX_TIMEOUT_SECS: u64 = 3_600;

/// Help topics supported by `owo-maker [--help]` and `owo-maker serve --help`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HelpTopic {
    /// Top-level `owo-maker` daemon usage.
    Root,
    /// `owo-maker serve` usage.
    Serve,
}

/// Parsed daemon command for `libexec/owo-maker`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliCommand {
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

/// Consumes a required argument following `flag_name`, rejecting missing values and
/// dash-prefixed sibling flags so `--workspace --read-only` fails closed.
fn take_flag_value<'a>(
    args: &'a [String],
    idx: &mut usize,
    flag_name: &str,
) -> Result<&'a str, String> {
    *idx += 1;
    let Some(val) = args.get(*idx).map(String::as_str) else {
        return Err(format!("missing value after {flag_name}"));
    };
    if val.is_empty() || val.starts_with('-') {
        return Err(format!(
            "invalid value '{val}' after {flag_name} (expected non-flag argument)"
        ));
    }
    Ok(val)
}

/// Consumes a required path flag value and validates it fail-closed.
fn take_path_flag(args: &[String], idx: &mut usize, flag_name: &str) -> Result<String, String> {
    let raw = take_flag_value(args, idx, flag_name)?;
    validate_cli_path(raw, flag_name)
}

/// Parses CLI arguments (excluding `argv[0]`) without any external argument-parsing crate.
pub fn parse_cli_args(args: &[String]) -> Result<CliCommand, String> {
    let Some(first) = args.first().map(String::as_str) else {
        return Ok(CliCommand::Help(HelpTopic::Root));
    };

    match first {
        "-h" | "--help" | "help" => {
            if args.get(1).map(String::as_str) == Some("serve") {
                Ok(CliCommand::Help(HelpTopic::Serve))
            } else {
                Ok(CliCommand::Help(HelpTopic::Root))
            }
        }
        "-V" | "--version" => Ok(CliCommand::Version),
        "serve" => parse_serve_args(&args[1..]),
        "doctor" | "mcad" | "ecad" | "blender" | "dfm" => Err(format!(
            "standalone `owo-maker {first}` was retired in favor of One-CLI; use `owo maker {first}` (and `owo mcp --service maker` / `owo ui maker`)"
        )),
        "mcp" => Err(
            "standalone `owo-maker mcp` was retired in favor of One-CLI; use `owo mcp --service maker`"
                .to_owned(),
        ),
        "ui" => Err(
            "standalone `owo-maker ui` was retired in favor of One-CLI; use `owo ui maker`"
                .to_owned(),
        ),
        other => Err(format!(
            "unknown subcommand '{other}'; libexec/owo-maker only accepts `serve`, `--help`, or `--version` (use `owo maker <action>`, `owo mcp --service maker`, or `owo ui maker`)"
        )),
    }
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
                let val = take_flag_value(args, &mut idx, "--profile")?;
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
                let raw = take_flag_value(args, &mut idx, "--idle-timeout-secs")?;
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

/// Executes the parsed daemon CLI command and returns a POSIX exit code.
pub fn run_cli<W: Write, E: Write, B: CadToolBackend + Sync>(
    args: &[String],
    mut writer: W,
    mut err_writer: E,
    backend: B,
) -> i32 {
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
            let owo_config_path = resolve_owo_config_path(&maker_config_path);
            if let Err(err) = init_maker_logger(owo_config_path.as_deref(), None) {
                let _ = writeln!(
                    err_writer,
                    "owo-maker serve: structured log sink unavailable (continuing): {err}"
                );
            }
            let approvals_dir_opt = (!service_cfg.approvals_dir.as_os_str().is_empty())
                .then(|| service_cfg.approvals_dir.clone());
            let service = MakerService::new(backend, service_cfg);
            let gate = ConnectionGate::new(MAX_CONNECTIONS);
            let ctl_state = Arc::new(CtlDaemonState::new());

            let resolved_owod = owod_socket_path.or_else(|| resolve_socket_path().ok());
            let direct_socket = listener.path().map(Path::to_path_buf);
            let mode_label = if launchd { "launchd" } else { "socket" };
            let read_only_label = if read_only { "true" } else { "false" };
            emit_daemon_lifecycle_log(
                LogLevel::Info,
                "daemon.started",
                &[("mode", mode_label), ("read_only", read_only_label)],
            );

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
                        emit_daemon_lifecycle_log(LogLevel::Info, "daemon.idle_shutdown", &[]);
                        ctl_state.mark_sleeping();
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
                                    emit_daemon_lifecycle_log(
                                        LogLevel::Warn,
                                        "ipc.connection_limit_reached",
                                        &[],
                                    );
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
                                emit_daemon_lifecycle_log(
                                    LogLevel::Warn,
                                    "ipc.peer_rejected",
                                    &[("reason", "peer_verification_failed")],
                                );
                                let _ =
                                    writeln!(err_writer, "owo-maker serve: peer rejected: {err}");
                                break;
                            }
                        }
                    }
                }

                ctl_state.request_shutdown();
            });
            emit_daemon_lifecycle_log(LogLevel::Info, "daemon.stopped", &[]);
            0
        }
    }
}

/// Returns concise usage help text for `topic`.
#[must_use]
pub fn usage_text(topic: HelpTopic) -> &'static str {
    match topic {
        HelpTopic::Root => {
            "owo-maker — Headless Apple Silicon zero-network daemon (libexec/owo-maker) for OwO Maker (ADR-0014)\n\n\
USAGE:\n  \
  owo-maker serve [--workspace <dir>] [--socket <path>] [--launchd] [--idle-timeout-secs <n>] [--owod-socket <path>] [--policy <path>] [--profile <name>] [--config <path>] [--approvals-dir <dir>] [--read-only]\n  \
  owo-maker --help | --version\n\n\
ONE-CLI ENTRYPOINTS:\n  \
  owo maker <action>         Invoke Maker actions via owod\n  \
  owo mcp --service maker    Expose Maker tools over MCP\n  \
  owo ui maker               Open the OwO Maker WebView\n"
        }
        HelpTopic::Serve => {
            "owo-maker serve — Serve Pillar 5 owo_maker_* Service RPC v1 over 0600 AF_UNIX control.sock and connect to owod.sock (owo-ctl/v1)\n\n\
USAGE:\n  \
  owo-maker serve [--workspace <dir>] [--socket <path>] [--launchd] [--idle-timeout-secs <n>] [--owod-socket <path>] [--policy <path>] [--profile <name>] [--config <path>] [--approvals-dir <dir>] [--read-only]\n"
        }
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

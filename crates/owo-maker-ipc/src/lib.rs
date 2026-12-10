//! Pillar 5 `owo_maker_*` Service RPC v1 over `0600` `AF_UNIX` `control.sock`,
//! fail-closed `~/.config/owo/mcp-policy.toml` loader, and Micro-Approval Card staging.

#[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
compile_error!("owo-maker-ipc only supports Apple Silicon macOS (aarch64-apple-darwin)");

mod approvals;
mod ctl_daemon;
mod doctor;
mod error;
mod framing;
mod gates;
mod launchd;
mod logging;
mod peer;
mod policy;
mod rpc;
mod security;
mod service;
mod transport;

pub use approvals::{
    ApprovalAction, ApprovalBackend, ApprovalDecision, ApprovalStatus, ApprovalStore,
    DEFAULT_APPROVAL_TTL_SECS, MicroApprovalCard, OwodApprovalBackend,
};
pub use ctl_daemon::{
    CtlDaemonConfig, CtlDaemonHandle, CtlDaemonState, DEFAULT_HEALTH_REPORT_INTERVAL,
    DEFAULT_STATE_DEBOUNCE, build_hello_params, build_maker_ability_manifest, maker_capabilities,
    run_ctl_reconnect_loop_ref, run_local_config_watcher, set_current_thread_utility_qos,
    spawn_ctl_daemon,
};
pub use doctor::{
    BINARY_NAME, DEFAULT_MACOS_FREECAD_BIN, DEFAULT_MACOS_FREECAD_CMD, ENV_OWO_FREECAD_BIN,
    FREECAD_PATH_NAMES, FREECAD_PROBE_MAX_OUTPUT_BYTES, FREECAD_PROBE_TIMEOUT, FreecadStatus,
    build_doctor_payload, probe_freecad, resolve_freecad_binary, resolve_freecad_binary_with_seams,
};
pub use error::IpcError;
pub use framing::{MAX_FRAME_BYTES, read_frame, read_frame_bytes, write_frame};
pub use gates::{DfmGatesReport, resolve_confined_gates_path, run_dfm_gates_report};
pub use launchd::{ControlSocketListener, LAUNCHD_CONTROL_SOCKET_NAME};
pub use logging::{
    MakerLoggingSettings, create_maker_logger, default_owo_config_path, emit_daemon_lifecycle_log,
    emit_maker_log, init_maker_logger, load_logging_settings_from_path,
    parse_logging_settings_from_json, parse_logging_settings_from_toml, resolve_owo_config_path,
};
pub use owo_ctl::{
    DEFAULT_MAX_FILE_MB, DEFAULT_MAX_ROTATED_FILES, LogContext, LogLevel, LoggerConfig,
    MAX_MAX_FILE_MB, MAX_MAX_ROTATED_FILES, MIN_MAX_FILE_MB, MIN_MAX_ROTATED_FILES, OwoLogger,
    PollInterest, PollReady, REDACTED, default_log_dir, parse_owo_log_env, redact_fields,
    resolve_socket_path, wait_ready,
};
pub use peer::{
    AuditToken, INVALID_AUDIT_TOKEN, PeerCodeSigningIdentity, PeerCredentials,
    validate_audit_token_fields, verify_peer, verify_peer_with_expected_uid,
};
pub use policy::{
    DEFAULT_MAKER_SERVICE_MODE, LoadedPolicy, MAX_POLICY_BYTES, MCP_POLICY_FILENAME, PolicyTier,
    default_policy_path, default_policy_path_with_env, load_maker_policy, parse_maker_policy_toml,
};
pub use rpc::{
    HealthResult, HealthStatus, PingResult, RpcClient, RpcErrorObj, RpcRequest, RpcResponse,
    SERVICE_RPC_SEMVER, SERVICE_RPC_VERSION, ServiceDescribeResult, ServiceHandler, ServiceToolDef,
    ToolCallParams, ToolCallResult, ToolContent, serve_rpc_connection,
    serve_rpc_connection_with_shutdown,
};
pub use security::{
    ApprovalTokenStore, DEFAULT_APPROVAL_TOKEN_TTL_SECS, audit_token_sha256, blake3_hash_bytes,
    blake3_hex, canonical_json_bytes, canonical_json_sha256, scan_json_for_secrets,
};
pub use service::{
    ActiveJobGuard, ActiveJobs, ERROR_CODE_INVALID_PARAMS, ERROR_CODE_POLICY_DENIED,
    ERROR_CODE_POLICY_OFF, ERROR_CODE_READ_ONLY_MODE, ERROR_CODE_UNKNOWN_TOOL,
    MAKER_COMMAND_MAPPINGS, MAX_RECENT_RUNS, MakerLiveStateSnapshot, MakerRunStateEvent,
    MakerService, MakerServiceConfig, PrintHandoffMetadata, RunEventSink, RunRecord, SERVICE_NAME,
    WIRE_PREFIX, all_service_tool_defs, command_to_wire_tool, internal_to_wire_tool,
    is_known_wire_tool, tool_invocation_requires_write, wire_to_command_name,
    wire_to_internal_tool,
};
pub use transport::{
    ConnectionGate, ConnectionPermit, DEFAULT_CONNECTION_IO_TIMEOUT, ENV_OWO_RUNTIME_DIR,
    MAX_CONNECTIONS, MAX_SUN_PATH_BYTES, UnixIpcListener, connect_verified, default_approvals_dir,
    default_approvals_dir_with_env, default_control_socket_path,
    default_control_socket_path_with_env, default_control_socket_path_with_env_and_darwin_tmp,
    serve_next, validate_socket_path, verify_private_dir, verify_socket_file,
};

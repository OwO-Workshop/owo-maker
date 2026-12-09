//! Pillar 5 `owo_maker_*` Service RPC v1 over `0600` `AF_UNIX` `control.sock`,
//! fail-closed `~/.config/owo/mcp-policy.toml` loader, and Micro-Approval Card staging.

#[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
compile_error!("owo-maker-ipc only supports Apple Silicon macOS (aarch64-apple-darwin)");

mod approvals;
mod error;
mod framing;
mod peer;
mod policy;
mod rpc;
mod service;
mod stdio;
mod transport;

pub use approvals::{
    ApprovalAction, ApprovalDecision, ApprovalStatus, ApprovalStore, DEFAULT_APPROVAL_TTL_SECS,
    MicroApprovalCard,
};
pub use error::IpcError;
pub use framing::{MAX_FRAME_BYTES, read_frame, read_frame_bytes, write_frame};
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
    SERVICE_RPC_VERSION, ServiceDescribeResult, ServiceHandler, ServiceToolDef, ToolCallParams,
    ToolCallResult, ToolContent, serve_rpc_connection,
};
pub use service::{
    ERROR_CODE_INVALID_PARAMS, ERROR_CODE_POLICY_DENIED, ERROR_CODE_POLICY_OFF,
    ERROR_CODE_READ_ONLY_MODE, ERROR_CODE_UNKNOWN_TOOL, MAX_RECENT_RUNS, MakerService,
    MakerServiceConfig, RunRecord, SERVICE_NAME, WIRE_PREFIX, all_service_tool_defs,
    internal_to_wire_tool, is_known_wire_tool, tool_invocation_requires_write,
    wire_to_internal_tool,
};
pub use stdio::{
    DEFAULT_MCP_PROTOCOL_VERSION, MCP_SERVER_NAME, run_maker_mcp_socket_bridge, run_maker_mcp_stdio,
};
pub use transport::{
    ConnectionGate, ConnectionPermit, DEFAULT_CONNECTION_IO_TIMEOUT, ENV_OWO_RUNTIME_DIR,
    MAX_CONNECTIONS, MAX_SUN_PATH_BYTES, UnixIpcListener, connect_verified, default_approvals_dir,
    default_approvals_dir_with_env, default_control_socket_path,
    default_control_socket_path_with_env, default_control_socket_path_with_env_and_darwin_tmp,
    serve_next, validate_socket_path, verify_private_dir, verify_socket_file,
};

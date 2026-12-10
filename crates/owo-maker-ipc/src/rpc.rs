//! Service RPC v1 wire types, synchronous client, and server loop matching `owo-control/crates/owo-ipc`.

use std::io::BufReader;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use owo_ctl::{PollInterest, wait_ready};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::IpcError;
use crate::framing::{read_frame, read_frame_bytes, write_frame};
use crate::peer::PeerCredentials;
use crate::transport::connect_verified;

/// OwO Service RPC protocol version.
pub const SERVICE_RPC_VERSION: u32 = 1;

/// SemVer 2.0.0 representation of the OwO Service RPC protocol version.
pub const SERVICE_RPC_SEMVER: &str = "1.0.0";

/// JSON-RPC 2.0 request envelope used over `AF_UNIX` Service RPC v1 sockets.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RpcRequest {
    /// Must be `"2.0"`.
    pub jsonrpc: String,
    /// Request identifier echoed in the matching response.
    pub id: Value,
    /// Service RPC v1 method name (`ping`, `health`, `service/describe`, `tools/call`).
    pub method: String,
    /// Optional JSON parameters payload.
    #[serde(default)]
    pub params: Value,
}

impl RpcRequest {
    /// Creates a new JSON-RPC 2.0 request.
    #[must_use]
    pub fn new(id: u64, method: impl Into<String>, params: Value) -> Self {
        Self {
            jsonrpc: "2.0".to_owned(),
            id: Value::from(id),
            method: method.into(),
            params,
        }
    }
}

/// JSON-RPC 2.0 error payload.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RpcErrorObj {
    /// Standard JSON-RPC 2.0 error code.
    pub code: i32,
    /// Plain-English error message.
    pub message: String,
    /// Optional structured error details.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

/// JSON-RPC 2.0 response envelope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RpcResponse {
    /// Always `"2.0"`.
    pub jsonrpc: String,
    /// Echoed request identifier.
    pub id: Value,
    /// Present on success.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    /// Present on error.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<RpcErrorObj>,
}

impl RpcResponse {
    /// Builds a success response.
    #[must_use]
    pub fn ok(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: "2.0".to_owned(),
            id,
            result: Some(result),
            error: None,
        }
    }

    /// Builds an error response.
    #[must_use]
    pub fn err(id: Value, code: i32, message: impl Into<String>) -> Self {
        Self {
            jsonrpc: "2.0".to_owned(),
            id,
            result: None,
            error: Some(RpcErrorObj {
                code,
                message: message.into(),
                data: None,
            }),
        }
    }
}

/// Result for Service RPC v1 `ping`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PingResult {
    /// Always `true` when the service is alive.
    pub ok: bool,
    /// Canonical service name (`"maker"`).
    pub service: String,
    /// Service binary version.
    pub version: String,
    /// Server process ID.
    pub pid: u32,
}

/// Service health state reported by `health`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HealthStatus {
    /// Service is healthy and ready.
    Ok,
    /// Service is running in a degraded or fail-closed state.
    Degraded,
    /// Service encountered a fatal error.
    Error,
}

/// Result for Service RPC v1 `health`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HealthResult {
    /// Overall health state.
    pub status: HealthStatus,
    /// Canonical service name (`"maker"`).
    pub service: String,
    /// Service binary version.
    pub version: String,
    /// Process uptime in seconds.
    pub uptime_secs: u64,
    /// Structured diagnostic details (policy tier, pending approvals, etc.).
    #[serde(default)]
    pub details: Value,
}

/// Tool definition advertised by `service/describe` for discovery by `owo mcp`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ServiceToolDef {
    /// Canonical wire name (`owo_maker_<action>`).
    pub name: String,
    /// Plain-English tool summary.
    pub description: String,
    /// JSON Schema for tool arguments.
    #[serde(rename = "inputSchema")]
    pub input_schema: Value,
    /// True when the tool does not mutate workspace or config state.
    #[serde(default)]
    pub read_only: bool,
    /// True when the tool may overwrite outputs or stage mutations.
    #[serde(default)]
    pub destructive: bool,
}

/// Result for Service RPC v1 `service/describe`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ServiceDescribeResult {
    /// Canonical service name (`"maker"`).
    pub service: String,
    /// Service binary version.
    pub version: String,
    /// Service RPC protocol version (`1`).
    pub protocol_version: u32,
    /// Optional SemVer 2.0.0 representation of the Service RPC protocol version (`"1.0.0"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol_semver: Option<String>,
    /// Advertised tools permitted under the active `mcp-policy.toml`.
    pub tools: Vec<ServiceToolDef>,
}

/// Parameters for Service RPC v1 `tools/call`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolCallParams {
    /// Canonical `owo_maker_*` wire tool name.
    pub name: String,
    /// JSON object tool arguments.
    #[serde(default)]
    pub arguments: Value,
}

/// Content item returned by `tools/call`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolContent {
    /// Content type (`"text"`).
    #[serde(rename = "type")]
    pub kind: String,
    /// Serialized text/JSON payload.
    pub text: String,
}

impl ToolContent {
    /// Convenience constructor for a plain text MCP content block.
    #[must_use]
    pub fn text(text: impl Into<String>) -> Self {
        Self {
            kind: "text".to_owned(),
            text: text.into(),
        }
    }
}

/// Result for Service RPC v1 `tools/call`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolCallResult {
    /// Returned content blocks.
    pub content: Vec<ToolContent>,
    /// True when the call failed with a domain/policy error.
    #[serde(default, rename = "isError")]
    pub is_error: bool,
}

/// Synchronous Service RPC v1 client over a peer-verified `0600` `AF_UNIX` socket.
pub struct RpcClient {
    reader: BufReader<UnixStream>,
    writer: UnixStream,
    next_id: AtomicU64,
}

impl RpcClient {
    /// Connects to `socket_path` with `0600`, `getpeereid()`, and `LOCAL_PEERTOKEN` verification.
    pub fn connect(socket_path: &Path, timeout: Duration) -> Result<Self, IpcError> {
        let (stream, _peer) = connect_verified(socket_path, timeout)?;
        let writer = stream.try_clone()?;
        let reader = BufReader::new(stream);
        Ok(Self {
            reader,
            writer,
            next_id: AtomicU64::new(1),
        })
    }

    /// Sends one RPC request and waits for the matching bounded response frame.
    pub fn call(&mut self, method: &str, params: Value) -> Result<Value, IpcError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let req = RpcRequest::new(id, method, params);
        write_frame(&mut self.writer, &req)?;

        let resp: RpcResponse = read_frame(&mut self.reader)?
            .ok_or_else(|| IpcError::Protocol("server closed connection before replying".into()))?;
        if resp.id != id {
            return Err(IpcError::Protocol(format!(
                "mismatched response id: expected {id}, got {}",
                resp.id
            )));
        }
        if let Some(err) = resp.error {
            return Err(IpcError::Rpc {
                code: err.code,
                message: err.message,
            });
        }
        resp.result
            .ok_or_else(|| IpcError::Protocol("response missing both result and error".into()))
    }

    /// Calls `ping`.
    pub fn ping(&mut self) -> Result<PingResult, IpcError> {
        let val = self.call("ping", Value::Object(serde_json::Map::new()))?;
        Ok(serde_json::from_value(val)?)
    }

    /// Calls `health`.
    pub fn health(&mut self) -> Result<HealthResult, IpcError> {
        let val = self.call("health", Value::Object(serde_json::Map::new()))?;
        Ok(serde_json::from_value(val)?)
    }

    /// Calls `service/describe`.
    pub fn describe(&mut self) -> Result<ServiceDescribeResult, IpcError> {
        let val = self.call("service/describe", Value::Object(serde_json::Map::new()))?;
        Ok(serde_json::from_value(val)?)
    }

    /// Calls `tools/call`.
    pub fn call_tool(&mut self, name: &str, arguments: Value) -> Result<ToolCallResult, IpcError> {
        let params = serde_json::to_value(ToolCallParams {
            name: name.to_owned(),
            arguments,
        })?;
        let val = self.call("tools/call", params)?;
        Ok(serde_json::from_value(val)?)
    }
}

/// Server-side handler trait for Service RPC v1.
pub trait ServiceHandler {
    /// Handles `ping`.
    fn ping(&self, peer: &PeerCredentials) -> Result<PingResult, IpcError>;
    /// Handles `health`.
    fn health(&self, peer: &PeerCredentials) -> Result<HealthResult, IpcError>;
    /// Handles `service/describe`.
    fn describe(&self, peer: &PeerCredentials) -> Result<ServiceDescribeResult, IpcError>;
    /// Handles `tools/call`.
    fn call_tool(
        &self,
        peer: &PeerCredentials,
        params: ToolCallParams,
    ) -> Result<ToolCallResult, IpcError>;
}

fn encode_rpc_result<T: Serialize>(id: Value, outcome: Result<T, IpcError>) -> RpcResponse {
    match outcome {
        Ok(res) => match serde_json::to_value(res) {
            Ok(v) => RpcResponse::ok(id, v),
            Err(e) => RpcResponse::err(id, -32603, e.to_string()),
        },
        Err(e) => RpcResponse::err(id, -32000, e.to_string()),
    }
}

/// Serves bounded Service RPC v1 frames on an already-verified peer `UnixStream` until EOF.
pub fn serve_rpc_connection<H: ServiceHandler>(
    stream: UnixStream,
    peer: &PeerCredentials,
    handler: &H,
) -> Result<(), IpcError> {
    let never_shutdown = AtomicBool::new(false);
    serve_rpc_connection_with_shutdown(stream, peer, handler, &never_shutdown, None)
}

/// Serves bounded Service RPC v1 frames on an already-verified peer `UnixStream` until EOF or
/// `shutdown` becomes `true`, polling readiness via `kqueue` so idle clients exit promptly on
/// `update.drain` within `ExitTimeOut`.
pub fn serve_rpc_connection_with_shutdown<H: ServiceHandler>(
    stream: UnixStream,
    peer: &PeerCredentials,
    handler: &H,
    shutdown: &AtomicBool,
    on_activity: Option<&dyn Fn()>,
) -> Result<(), IpcError> {
    let raw_fd = stream.as_raw_fd();
    let mut writer = stream.try_clone()?;
    let mut reader = BufReader::new(stream);

    loop {
        if reader.buffer().is_empty() {
            loop {
                if shutdown.load(Ordering::SeqCst) {
                    return Ok(());
                }
                let ready = wait_ready(raw_fd, PollInterest::Readable, Duration::from_millis(100))?;
                if ready.readable || ready.hangup {
                    break;
                }
            }
        }
        let Some(raw_bytes) = read_frame_bytes(&mut reader)? else {
            break;
        };
        if let Some(cb) = on_activity {
            cb();
        }
        if raw_bytes.is_empty() {
            write_frame(
                &mut writer,
                &RpcResponse::err(Value::Null, -32700, "parse error: empty frame"),
            )?;
            continue;
        }
        let req: RpcRequest = match serde_json::from_slice(&raw_bytes) {
            Ok(req) => req,
            Err(err) => {
                write_frame(
                    &mut writer,
                    &RpcResponse::err(Value::Null, -32700, format!("parse error: {err}")),
                )?;
                continue;
            }
        };
        if !(req.id.is_string() || req.id.is_number() || req.id.is_null()) {
            write_frame(
                &mut writer,
                &RpcResponse::err(
                    Value::Null,
                    -32600,
                    "invalid request: id must be a string, number, or null",
                ),
            )?;
            continue;
        }
        if req.jsonrpc != "2.0" {
            write_frame(
                &mut writer,
                &RpcResponse::err(req.id, -32600, "invalid request: jsonrpc must be \"2.0\""),
            )?;
            continue;
        }
        let resp = match req.method.as_str() {
            "ping" => encode_rpc_result(req.id, handler.ping(peer)),
            "health" => encode_rpc_result(req.id, handler.health(peer)),
            "service/describe" => encode_rpc_result(req.id, handler.describe(peer)),
            "tools/call" => match serde_json::from_value::<ToolCallParams>(req.params) {
                Ok(params) => encode_rpc_result(req.id, handler.call_tool(peer, params)),
                Err(e) => RpcResponse::err(req.id, -32602, format!("invalid params: {e}")),
            },
            other => RpcResponse::err(req.id, -32601, format!("method not found: {other}")),
        };
        write_frame(&mut writer, &resp)?;
    }
    Ok(())
}

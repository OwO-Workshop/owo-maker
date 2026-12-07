//! Synchronous zero-network JSON-RPC 2.0 stdio MCP bridge exposing `owo_maker_*` tools
//! either directly via [`MakerService`] or bridged over a `0600` `AF_UNIX` `control.sock`.

use std::io::{self, BufRead, Write};
use std::path::Path;
use std::time::Duration;

use owo_cad_mcp::CadToolBackend;
use serde_json::{Value, json};

use crate::framing::MAX_FRAME_BYTES;
use crate::rpc::{RpcClient, ServiceToolDef, ToolCallResult};
use crate::service::{MakerService, SERVICE_NAME};

/// MCP server name advertised in `initialize.result.serverInfo.name`.
pub const MCP_SERVER_NAME: &str = "owo-maker";

/// Default MCP protocol version echoed when the client omits `protocolVersion`.
pub const DEFAULT_MCP_PROTOCOL_VERSION: &str = "2024-11-05";

const JSONRPC_PARSE_ERROR: i64 = -32700;
const JSONRPC_INVALID_REQUEST: i64 = -32600;
const JSONRPC_METHOD_NOT_FOUND: i64 = -32601;
const JSONRPC_INVALID_PARAMS: i64 = -32602;
const JSONRPC_INTERNAL_ERROR: i64 = -32603;

/// Internal bridge target implemented by both in-process [`MakerService`] and remote [`RpcClient`].
trait McpBridgeTarget {
    fn server_version(&self) -> String;
    fn list_tools(&mut self) -> Result<Vec<ServiceToolDef>, String>;
    fn call_tool(&mut self, name: &str, arguments: Value) -> Result<ToolCallResult, String>;
}

struct InProcessTarget<'a, B: CadToolBackend> {
    service: &'a MakerService<B>,
}

impl<B: CadToolBackend> McpBridgeTarget for InProcessTarget<'_, B> {
    fn server_version(&self) -> String {
        self.service.config().service_version.clone()
    }

    fn list_tools(&mut self) -> Result<Vec<ServiceToolDef>, String> {
        Ok(self.service.list_tools())
    }

    fn call_tool(&mut self, name: &str, arguments: Value) -> Result<ToolCallResult, String> {
        Ok(self.service.invoke_tool(name, &arguments))
    }
}

struct SocketTarget {
    client: RpcClient,
    version: String,
}

impl McpBridgeTarget for SocketTarget {
    fn server_version(&self) -> String {
        self.version.clone()
    }

    fn list_tools(&mut self) -> Result<Vec<ServiceToolDef>, String> {
        let desc = self.client.describe().map_err(|e| e.to_string())?;
        Ok(desc.tools)
    }

    fn call_tool(&mut self, name: &str, arguments: Value) -> Result<ToolCallResult, String> {
        self.client
            .call_tool(name, arguments)
            .map_err(|e| e.to_string())
    }
}

/// Runs the standalone `owo-maker mcp` JSON-RPC 2.0 stdio loop backed directly by [`MakerService`].
pub fn run_maker_mcp_stdio<R, W, E, B>(
    reader: R,
    writer: W,
    err_writer: E,
    service: &MakerService<B>,
) -> io::Result<()>
where
    R: BufRead,
    W: Write,
    E: Write,
    B: CadToolBackend,
{
    let mut target = InProcessTarget { service };
    run_stdio_loop(reader, writer, err_writer, &mut target)
}

/// Runs the `owo-maker mcp --socket <path>` stdio bridge forwarding to a peer-verified `control.sock`.
pub fn run_maker_mcp_socket_bridge<R, W, E>(
    reader: R,
    writer: W,
    err_writer: E,
    socket_path: &Path,
    timeout: Duration,
) -> io::Result<()>
where
    R: BufRead,
    W: Write,
    E: Write,
{
    let mut client = RpcClient::connect(socket_path, timeout)
        .map_err(|err| io::Error::other(format!("failed connecting to control.sock: {err}")))?;
    let ping = client
        .ping()
        .map_err(|err| io::Error::other(format!("control.sock ping failed: {err}")))?;
    if ping.service != SERVICE_NAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "unexpected service '{}' on control.sock (expected '{SERVICE_NAME}')",
                ping.service
            ),
        ));
    }
    let mut target = SocketTarget {
        client,
        version: ping.version,
    };
    run_stdio_loop(reader, writer, err_writer, &mut target)
}

enum BoundedLine {
    Eof,
    Line(Vec<u8>),
    Overflowed,
}

fn read_bounded_line<R: BufRead>(reader: &mut R, max_bytes: usize) -> io::Result<BoundedLine> {
    let mut buf = Vec::new();
    let mut overflowed = false;

    loop {
        let available = match reader.fill_buf() {
            Ok(slice) => slice,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        };
        if available.is_empty() {
            if overflowed {
                return Ok(BoundedLine::Overflowed);
            }
            if buf.is_empty() {
                return Ok(BoundedLine::Eof);
            }
            if buf.last() == Some(&b'\r') {
                buf.pop();
            }
            if buf.len() > max_bytes {
                return Ok(BoundedLine::Overflowed);
            }
            return Ok(BoundedLine::Line(buf));
        }

        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            if !overflowed {
                let mut chunk = &available[..nl_pos];
                if chunk.last() == Some(&b'\r') {
                    chunk = &chunk[..chunk.len() - 1];
                } else if chunk.is_empty() && buf.last() == Some(&b'\r') {
                    buf.pop();
                }
                if buf.len().saturating_add(chunk.len()) > max_bytes {
                    overflowed = true;
                } else {
                    buf.extend_from_slice(chunk);
                }
            }
            reader.consume(nl_pos + 1);
            return Ok(if overflowed {
                BoundedLine::Overflowed
            } else {
                BoundedLine::Line(buf)
            });
        }

        let len = available.len();
        if !overflowed {
            if buf.len().saturating_add(len) > max_bytes.saturating_add(1) {
                overflowed = true;
                buf.clear();
            } else {
                buf.extend_from_slice(available);
            }
        }
        reader.consume(len);
    }
}

fn write_json_line<W: Write>(writer: &mut W, payload: &Value) -> io::Result<()> {
    let encoded = serde_json::to_string(payload)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    writeln!(writer, "{encoded}")?;
    writer.flush()
}

fn jsonrpc_error(id: Value, code: i64, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message.into(),
        }
    })
}

fn jsonrpc_result(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

fn is_valid_jsonrpc_id(id: &Value) -> bool {
    id.is_string() || id.is_number() || id.is_null()
}

fn run_stdio_loop<R, W, E, T>(
    mut reader: R,
    mut writer: W,
    mut err_writer: E,
    target: &mut T,
) -> io::Result<()>
where
    R: BufRead,
    W: Write,
    E: Write,
    T: McpBridgeTarget,
{
    loop {
        match read_bounded_line(&mut reader, MAX_FRAME_BYTES)? {
            BoundedLine::Eof => return Ok(()),
            BoundedLine::Overflowed => {
                let _ = writeln!(
                    err_writer,
                    "owo-maker mcp: drained oversized frame (> {MAX_FRAME_BYTES} bytes)"
                );
                write_json_line(
                    &mut writer,
                    &jsonrpc_error(
                        Value::Null,
                        JSONRPC_PARSE_ERROR,
                        format!(
                            "Parse error: frame exceeds maximum size of {MAX_FRAME_BYTES} bytes"
                        ),
                    ),
                )?;
            }
            BoundedLine::Line(bytes) => {
                if bytes.iter().all(u8::is_ascii_whitespace) {
                    continue;
                }
                if let Some(resp) = handle_frame(&bytes, target) {
                    write_json_line(&mut writer, &resp)?;
                }
            }
        }
    }
}

fn handle_frame<T: McpBridgeTarget>(raw_bytes: &[u8], target: &mut T) -> Option<Value> {
    let Ok(raw_str) = std::str::from_utf8(raw_bytes) else {
        return Some(jsonrpc_error(
            Value::Null,
            JSONRPC_PARSE_ERROR,
            "Parse error: frame is not valid UTF-8",
        ));
    };
    let Ok(parsed) = serde_json::from_str::<Value>(raw_str) else {
        return Some(jsonrpc_error(
            Value::Null,
            JSONRPC_PARSE_ERROR,
            "Parse error: invalid JSON",
        ));
    };
    let Some(obj) = parsed.as_object() else {
        return Some(jsonrpc_error(
            Value::Null,
            JSONRPC_INVALID_REQUEST,
            "Invalid Request: expected JSON object",
        ));
    };

    let has_id = obj.contains_key("id");
    let request_id = match obj.get("id") {
        Some(id) if is_valid_jsonrpc_id(id) => id.clone(),
        Some(_) => {
            return Some(jsonrpc_error(
                Value::Null,
                JSONRPC_INVALID_REQUEST,
                "Invalid Request: id must be a string, number, or null",
            ));
        }
        None => Value::Null,
    };

    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Some(jsonrpc_error(
            request_id,
            JSONRPC_INVALID_REQUEST,
            "Invalid Request: jsonrpc must be \"2.0\"",
        ));
    }
    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        return Some(jsonrpc_error(
            request_id,
            JSONRPC_INVALID_REQUEST,
            "Invalid Request: missing string method",
        ));
    };

    if !has_id {
        return None;
    }

    let params = obj.get("params");
    match method {
        "initialize" => {
            let protocol_version = params
                .and_then(Value::as_object)
                .and_then(|p| p.get("protocolVersion"))
                .and_then(Value::as_str)
                .filter(|v| {
                    !v.is_empty() && v.len() <= 64 && v.bytes().all(|b| b.is_ascii_graphic())
                })
                .unwrap_or(DEFAULT_MCP_PROTOCOL_VERSION);
            Some(jsonrpc_result(
                request_id,
                json!({
                    "protocolVersion": protocol_version,
                    "capabilities": { "tools": {} },
                    "serverInfo": {
                        "name": MCP_SERVER_NAME,
                        "version": target.server_version(),
                    }
                }),
            ))
        }
        "ping" => Some(jsonrpc_result(request_id, json!({}))),
        "tools/list" => match target.list_tools() {
            Ok(tools) => {
                let wire_tools: Vec<Value> = tools
                    .into_iter()
                    .map(|t| {
                        json!({
                            "name": t.name,
                            "description": t.description,
                            "inputSchema": t.input_schema,
                            "annotations": {
                                "readOnlyHint": t.read_only,
                                "destructiveHint": t.destructive,
                                "idempotentHint": t.read_only,
                                "openWorldHint": false,
                            }
                        })
                    })
                    .collect();
                Some(jsonrpc_result(request_id, json!({ "tools": wire_tools })))
            }
            Err(err) => Some(jsonrpc_error(request_id, JSONRPC_INTERNAL_ERROR, err)),
        },
        "tools/call" => {
            let Some(params_obj) = params.and_then(Value::as_object) else {
                return Some(jsonrpc_error(
                    request_id,
                    JSONRPC_INVALID_PARAMS,
                    "Invalid params: tools/call requires a JSON object",
                ));
            };
            let Some(tool_name) = params_obj
                .get("name")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            else {
                return Some(jsonrpc_error(
                    request_id,
                    JSONRPC_INVALID_PARAMS,
                    "Invalid params: tools/call requires non-empty string 'name'",
                ));
            };
            let tool_args = match params_obj.get("arguments") {
                None => Value::Object(serde_json::Map::new()),
                Some(v) if v.is_object() => v.clone(),
                Some(_) => {
                    return Some(jsonrpc_error(
                        request_id,
                        JSONRPC_INVALID_PARAMS,
                        "Invalid params: 'arguments' must be a JSON object",
                    ));
                }
            };
            match target.call_tool(tool_name, tool_args) {
                Ok(res) => Some(jsonrpc_result(
                    request_id,
                    serde_json::to_value(res).unwrap_or_else(|_| json!({ "isError": true })),
                )),
                Err(err) => Some(jsonrpc_error(request_id, JSONRPC_INTERNAL_ERROR, err)),
            }
        }
        other => Some(jsonrpc_error(
            request_id,
            JSONRPC_METHOD_NOT_FOUND,
            format!("Method not found: {other}"),
        )),
    }
}

//! Hand-rolled synchronous zero-network JSON-RPC 2.0 stdio transport with bounded 1 MiB framing.

use std::io::{self, BufRead, Write};

use serde_json::{Value, json};

use crate::dispatch::{CadToolBackend, DispatchOutcome, dispatch_tool_call};
use crate::logger::{LogLevel, StructuredStderrLogger};
use crate::schema::tool_definitions_json;
use crate::{DEFAULT_PROTOCOL_VERSION, MAX_FRAME_BYTES, SERVER_NAME, ServerConfig};

/// JSON-RPC 2.0 Parse error code.
const JSONRPC_PARSE_ERROR: i64 = -32700;
/// JSON-RPC 2.0 Invalid Request error code.
const JSONRPC_INVALID_REQUEST: i64 = -32600;
/// JSON-RPC 2.0 Method not found error code.
const JSONRPC_METHOD_NOT_FOUND: i64 = -32601;
/// JSON-RPC 2.0 Invalid params error code.
const JSONRPC_INVALID_PARAMS: i64 = -32602;

/// Outcome of reading a single bounded newline-delimited frame from stdin.
#[derive(Debug, PartialEq, Eq)]
enum BoundedLine {
    /// Reached EOF with no remaining bytes.
    Eof,
    /// Successfully read a frame within `MAX_FRAME_BYTES` (without trailing `\r`/`\n`).
    Line(Vec<u8>),
    /// Frame exceeded `MAX_FRAME_BYTES`; remaining bytes through the next `\n` (or EOF) were drained cleanly.
    Overflowed,
}

/// Reads one newline-delimited frame from `reader` without buffering more than `max_bytes`.
/// Retries `EINTR` and drains overflowing lines through the next `\n` (or EOF) so subsequent frames stay aligned.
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
            trim_trailing_cr(&mut buf);
            if buf.len() > max_bytes {
                return Ok(BoundedLine::Overflowed);
            }
            return Ok(BoundedLine::Line(buf));
        }

        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            if !overflowed {
                // Exclude a trailing `\r` before the size check so an exact `max_bytes` CRLF frame never false-overflows.
                let mut chunk = &available[..nl_pos];
                if chunk.last() == Some(&b'\r') {
                    chunk = &chunk[..chunk.len() - 1];
                } else if chunk.is_empty() {
                    trim_trailing_cr(&mut buf);
                }
                if buf.len().saturating_add(chunk.len()) > max_bytes {
                    overflowed = true;
                } else {
                    buf.extend_from_slice(chunk);
                }
            }
            reader.consume(nl_pos + 1);
            if overflowed {
                return Ok(BoundedLine::Overflowed);
            }
            return Ok(BoundedLine::Line(buf));
        }

        let len = available.len();
        if !overflowed {
            // Allow 1 extra byte before `\n` only if the line might end with `\r\n`; finalized on `\n`/EOF.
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

/// Strips a single trailing `\r` byte for CRLF compatibility.
fn trim_trailing_cr(buf: &mut Vec<u8>) {
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
}

/// Writes one compact JSON-RPC 2.0 response line to `writer` and flushes immediately.
fn write_json_line<W: Write>(writer: &mut W, payload: &Value) -> io::Result<()> {
    let encoded = serde_json::to_string(payload)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    writeln!(writer, "{encoded}")?;
    writer.flush()
}

/// Formats a JSON-RPC 2.0 error envelope.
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

/// Formats a JSON-RPC 2.0 success envelope.
fn jsonrpc_result(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

/// Validates that a JSON-RPC `id` is a string, number, or null.
fn is_valid_jsonrpc_id(id: &Value) -> bool {
    id.is_string() || id.is_number() || id.is_null()
}

/// Runs the synchronous JSON-RPC 2.0 stdio MCP server loop over injectable streams until EOF.
pub fn run_mcp_io<R: BufRead, W: Write, E: Write, B: CadToolBackend>(
    mut reader: R,
    mut writer: W,
    err_writer: E,
    backend: &B,
    config: &ServerConfig,
) -> io::Result<()> {
    let mut logger = StructuredStderrLogger::new(err_writer);
    logger.log(
        LogLevel::Info,
        "server_started",
        json!({
            "version": config.server_version,
            "read_only": config.read_only,
        }),
    );

    loop {
        match read_bounded_line(&mut reader, MAX_FRAME_BYTES)? {
            BoundedLine::Eof => {
                logger.log(LogLevel::Info, "server_stopped", json!({ "reason": "eof" }));
                return Ok(());
            }
            BoundedLine::Overflowed => {
                logger.log(
                    LogLevel::Warn,
                    "frame_overflow_drained",
                    json!({ "max_frame_bytes": MAX_FRAME_BYTES }),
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
                if let Some(response) = handle_frame(&bytes, backend, config, &mut logger) {
                    write_json_line(&mut writer, &response)?;
                }
            }
        }
    }
}

/// Processes a single raw JSON-RPC 2.0 frame, returning `None` strictly for valid silent notifications.
fn handle_frame<E: Write, B: CadToolBackend>(
    raw_bytes: &[u8],
    backend: &B,
    config: &ServerConfig,
    logger: &mut StructuredStderrLogger<E>,
) -> Option<Value> {
    let raw_str = match std::str::from_utf8(raw_bytes) {
        Ok(s) => s,
        Err(_) => {
            logger.log(LogLevel::Warn, "invalid_utf8_frame", json!({}));
            return Some(jsonrpc_error(
                Value::Null,
                JSONRPC_PARSE_ERROR,
                "Parse error: frame is not valid UTF-8",
            ));
        }
    };

    let parsed: Value = match serde_json::from_str(raw_str) {
        Ok(val) => val,
        Err(_) => {
            logger.log(LogLevel::Warn, "invalid_json_frame", json!({}));
            return Some(jsonrpc_error(
                Value::Null,
                JSONRPC_PARSE_ERROR,
                "Parse error: invalid JSON",
            ));
        }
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

    // Per JSON-RPC 2.0, valid notifications (omitting "id") must never emit stdout responses.
    if !has_id {
        logger.log(
            LogLevel::Info,
            "notification_received",
            json!({ "method": method }),
        );
        return None;
    }

    let params = obj.get("params");

    match method {
        "initialize" => {
            let protocol_version = params
                .and_then(Value::as_object)
                .and_then(|p| p.get("protocolVersion"))
                .and_then(Value::as_str)
                .unwrap_or(DEFAULT_PROTOCOL_VERSION);

            logger.log(
                LogLevel::Info,
                "client_initialized",
                json!({ "protocolVersion": protocol_version }),
            );

            Some(jsonrpc_result(
                request_id,
                json!({
                    "protocolVersion": protocol_version,
                    "capabilities": {
                        "tools": {}
                    },
                    "serverInfo": {
                        "name": SERVER_NAME,
                        "version": config.server_version
                    }
                }),
            ))
        }
        "ping" => Some(jsonrpc_result(request_id, json!({}))),
        "tools/list" => Some(jsonrpc_result(
            request_id,
            json!({ "tools": tool_definitions_json(config.read_only) }),
        )),
        "tools/call" => Some(handle_tools_call(
            request_id, params, backend, config, logger,
        )),
        other => Some(jsonrpc_error(
            request_id,
            JSONRPC_METHOD_NOT_FOUND,
            format!("Method not found: {other}"),
        )),
    }
}

/// Validates `tools/call` parameters and delegates execution to the shared dispatcher (`RULE-027`).
fn handle_tools_call<E: Write, B: CadToolBackend>(
    request_id: Value,
    params: Option<&Value>,
    backend: &B,
    config: &ServerConfig,
    logger: &mut StructuredStderrLogger<E>,
) -> Value {
    let Some(params_obj) = params.and_then(Value::as_object) else {
        return jsonrpc_error(
            request_id,
            JSONRPC_INVALID_PARAMS,
            "Invalid params: tools/call requires a JSON object params payload",
        );
    };

    let Some(tool_name) = params_obj
        .get("name")
        .and_then(Value::as_str)
        .filter(|name| !name.is_empty())
    else {
        return jsonrpc_error(
            request_id,
            JSONRPC_INVALID_PARAMS,
            "Invalid params: tools/call requires non-empty string 'name'",
        );
    };

    let tool_args = match params_obj.get("arguments") {
        None => Value::Object(serde_json::Map::new()),
        Some(args) if args.is_object() => args.clone(),
        Some(_) => {
            return jsonrpc_error(
                request_id,
                JSONRPC_INVALID_PARAMS,
                "Invalid params: 'arguments' must be a JSON object",
            );
        }
    };

    logger.log(
        LogLevel::Info,
        "tool_call_dispatch",
        json!({ "tool": tool_name, "read_only": config.read_only }),
    );

    match dispatch_tool_call(backend, config, tool_name, &tool_args) {
        DispatchOutcome::InvalidParams(msg) => {
            logger.log(
                LogLevel::Warn,
                "tool_call_invalid_params",
                json!({ "tool": tool_name }),
            );
            jsonrpc_error(request_id, JSONRPC_INVALID_PARAMS, msg)
        }
        DispatchOutcome::Success(payload) => {
            let text = serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_owned());
            jsonrpc_result(
                request_id,
                json!({
                    "isError": false,
                    "content": [{ "type": "text", "text": text }]
                }),
            )
        }
        DispatchOutcome::DomainError(err) => {
            logger.log(
                LogLevel::Warn,
                "tool_call_domain_error",
                json!({ "tool": tool_name, "error_code": err.error_code }),
            );
            let text = serde_json::to_string(&err).unwrap_or_else(|_| {
                format!(
                    "{{\"error_code\":\"{}\",\"message\":\"{}\"}}",
                    err.error_code, err.message
                )
            });
            jsonrpc_result(
                request_id,
                json!({
                    "isError": true,
                    "content": [{ "type": "text", "text": text }]
                }),
            )
        }
    }
}

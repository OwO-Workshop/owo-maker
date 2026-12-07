//! Single shared tool dispatch path used by both MCP `tools/call` and CLI `doctor`/`call` (`RULE-027`).

use serde::Serialize;
use serde_json::Value;

use crate::ServerConfig;
use crate::schema::{find_tool_definition, validate_against_schema};

/// Stable error code returned when a write operation is attempted under `--read-only`.
pub(crate) const ERROR_CODE_READ_ONLY_MODE: &str = "READ_ONLY_MODE";

/// Domain error returned by policy checks or backend execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ToolDomainError {
    /// Stable uppercase machine-readable error code (e.g., `"READ_ONLY_MODE"`).
    pub error_code: String,
    /// Plain-English explanation of the failure.
    pub message: String,
}

impl ToolDomainError {
    /// Creates a domain error with `error_code` and `message`.
    pub fn new(error_code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            error_code: error_code.into(),
            message: message.into(),
        }
    }

    /// Constructs the canonical `--read-only` write-blocking domain error for `tool_name`.
    pub(crate) fn read_only_blocked(tool_name: &str) -> Self {
        Self::new(
            ERROR_CODE_READ_ONLY_MODE,
            format!(
                "tool '{tool_name}' requires write access and is blocked while running in --read-only mode"
            ),
        )
    }
}

/// Injectable backend trait executing schema-validated tool calls.
pub trait CadToolBackend {
    /// Executes `tool_name` with validated JSON object `arguments` under `config`.
    fn call_tool(
        &self,
        tool_name: &str,
        arguments: &Value,
        config: &ServerConfig,
    ) -> Result<Value, ToolDomainError>;
}

/// Result of running policy checks, schema validation, and tool execution through the shared dispatcher.
#[derive(Debug, Clone, PartialEq)]
pub enum DispatchOutcome {
    /// Tool succeeded with a structured JSON payload.
    Success(Value),
    /// Tool was blocked by `--read-only` or failed with a structured domain error (`isError: true`).
    DomainError(ToolDomainError),
    /// Unknown tool name or JSON Schema violation (maps to JSON-RPC `-32602` Invalid params).
    InvalidParams(String),
}

/// Executes tool lookup, `--read-only` policy enforcement, recursive JSON Schema validation,
/// and backend invocation through one shared code path (`RULE-027`).
pub fn dispatch_tool_call<B: CadToolBackend>(
    backend: &B,
    config: &ServerConfig,
    tool_name: &str,
    arguments: &Value,
) -> DispatchOutcome {
    let Some(definition) = find_tool_definition(tool_name) else {
        return DispatchOutcome::InvalidParams(format!("unknown tool '{tool_name}'"));
    };

    if !arguments.is_object() {
        return DispatchOutcome::InvalidParams(format!(
            "tool '{tool_name}' arguments must be a JSON object"
        ));
    }

    // Enforce `--read-only` before full required-field validation so write-blocked callers always receive `READ_ONLY_MODE`.
    if config.read_only && definition.requires_write(arguments) {
        return DispatchOutcome::DomainError(ToolDomainError::read_only_blocked(tool_name));
    }

    if let Err(schema_err) = validate_against_schema(arguments, &definition.input_schema) {
        return DispatchOutcome::InvalidParams(format!(
            "invalid arguments for tool '{tool_name}': {schema_err}"
        ));
    }

    match backend.call_tool(tool_name, arguments, config) {
        Ok(payload) => DispatchOutcome::Success(payload),
        Err(domain_err) => DispatchOutcome::DomainError(domain_err),
    }
}

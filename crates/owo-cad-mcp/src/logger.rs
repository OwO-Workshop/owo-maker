//! Redacting structured JSON-line logger strictly targeting `stderr` so `stdout` stays pure JSON-RPC 2.0.

use std::io::Write;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;
use serde_json::{Map, Value, json};

use crate::SERVER_NAME;

/// Secret key tokens redacted case-insensitively in structured log fields (`host/mcp` parity).
const SECRET_KEY_TOKENS: [&str; 5] = ["key", "token", "password", "authorization", "secret"];

/// Replacement marker emitted in place of redacted secret values.
const REDACTED_PLACEHOLDER: &str = "[redacted]";

/// Structured log severity level emitted in `stderr` JSON-line records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    /// Informational server lifecycle or dispatch event.
    Info,
    /// Recoverable protocol, validation, or policy warning.
    Warn,
}

/// Returns `true` when `field_name` matches `/(key|token|password|authorization|secret)/i`.
#[must_use]
fn is_secret_field_name(field_name: &str) -> bool {
    let lower = field_name.to_ascii_lowercase();
    SECRET_KEY_TOKENS.iter().any(|token| lower.contains(token))
}

/// Recursively redacts values whose enclosing JSON object key matches a secret token.
#[must_use]
pub fn redact_json_value(value: &Value) -> Value {
    match value {
        Value::Array(items) => Value::Array(items.iter().map(redact_json_value).collect()),
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (field, field_value) in map {
                if is_secret_field_name(field) {
                    out.insert(
                        field.clone(),
                        Value::String(REDACTED_PLACEHOLDER.to_owned()),
                    );
                } else {
                    out.insert(field.clone(), redact_json_value(field_value));
                }
            }
            Value::Object(out)
        }
        _ => value.clone(),
    }
}

/// Structured JSON-line logger writing exclusively to a caller-supplied `stderr` sink.
pub struct StructuredStderrLogger<E: Write> {
    /// Destination writer receiving newline-delimited JSON log records.
    writer: E,
}

impl<E: Write> StructuredStderrLogger<E> {
    /// Creates a new redacting stderr logger writing to `writer`.
    pub fn new(writer: E) -> Self {
        Self { writer }
    }

    /// Formats and writes one redacted JSON-line log record; ignores broken-pipe errors so logging never panics.
    pub fn log(&mut self, level: LogLevel, event: &str, fields: Value) {
        let timestamp_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|dur| dur.as_millis())
            .unwrap_or(0);

        let mut record = Map::new();
        let redacted = redact_json_value(&fields);
        match redacted {
            Value::Object(map) => {
                for (k, v) in map {
                    record.insert(k, v);
                }
            }
            Value::Null => {}
            other => {
                record.insert("detail".to_owned(), other);
            }
        }

        // Write authoritative envelope keys last so caller-supplied fields cannot spoof log metadata.
        record.insert("timestamp_ms".to_owned(), json!(timestamp_ms));
        record.insert("level".to_owned(), json!(level));
        record.insert("service".to_owned(), Value::String(SERVER_NAME.to_owned()));
        record.insert("event".to_owned(), Value::String(event.to_owned()));

        if let Ok(line) = serde_json::to_string(&Value::Object(record)) {
            let _ = writeln!(self.writer, "{line}");
            let _ = self.writer.flush();
        }
    }
}

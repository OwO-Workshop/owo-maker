//! Typed domain errors for `owo-cad-core`.

use thiserror::Error;

/// Result alias for `owo-cad-core` operations.
pub type CadCoreResult<T> = Result<T, CadCoreError>;

/// Errors returned by `owo-cad-core` parsers, emitters, and verification engines.
#[derive(Debug, Error)]
pub enum CadCoreError {
    /// Failed to lex or parse a KiCad S-expression document.
    #[error("S-expression parse error at line {line}, column {column}: {message}")]
    SexprParse {
        /// 1-based line number where the parse error occurred.
        line: usize,
        /// 1-based column number where the parse error occurred.
        column: usize,
        /// Human-readable description of the syntax error.
        message: String,
    },

    /// The shared ECAD intermediate representation violates an invariant.
    #[error("invalid design IR: {message}")]
    InvalidDesignIr {
        /// Description of the violated design invariant.
        message: String,
    },

    /// Failed to parse a KiCad schematic, board, library table, or netlist document.
    #[error("invalid KiCad {kind} document: {message}")]
    KicadFormat {
        /// KiCad document kind (for example, `kicad_sch`, `kicad_pcb`, `sym-lib-table`).
        kind: String,
        /// Reason the KiCad document could not be parsed.
        message: String,
    },

    /// A library URI violates `ADR-0002` path hygiene or `${KIPRJMOD}` locality.
    #[error("invalid library URI '{uri}': {reason}")]
    InvalidLibraryUri {
        /// Offending library URI string.
        uri: String,
        /// Reason the URI was rejected.
        reason: String,
    },

    /// Failed to parse a `connectivity-tests.toml` specification.
    #[error("connectivity-tests.toml parse error: {message}")]
    ConnectivityParse {
        /// TOML deserialization error message.
        message: String,
    },

    /// A rule in `connectivity-tests.toml` is malformed or references invalid data.
    #[error("invalid connectivity rule '{rule_id}': {message}")]
    InvalidConnectivityRule {
        /// Identifier of the invalid rule.
        rule_id: String,
        /// Explanation of why the rule definition is invalid.
        message: String,
    },

    /// Failed to parse a C pin-lock header or QMK `keyboard.json` file.
    #[error("firmware pin lock parse error: {message}")]
    FirmwareParse {
        /// Explanation of the parse failure.
        message: String,
    },

    /// Failed to serialize or deserialize JSON payloads.
    #[error("JSON error while {context}: {source}")]
    Json {
        /// Operation that failed.
        context: String,
        /// Underlying `serde_json` error.
        #[source]
        source: serde_json::Error,
    },

    /// Filesystem I/O failure while reading a referenced firmware source.
    #[error("I/O error while {context}: {source}")]
    Io {
        /// Operation that failed.
        context: String,
        /// Underlying OS I/O error.
        #[source]
        source: std::io::Error,
    },
}

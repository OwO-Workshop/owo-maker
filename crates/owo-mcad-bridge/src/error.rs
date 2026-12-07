//! Typed domain errors for `owo-mcad-bridge`.

use owo_cad_fs::CadFsError;
use thiserror::Error;

/// Convenience result alias returning [`McadBridgeError`].
pub type McadBridgeResult<T> = Result<T, McadBridgeError>;

/// Fail-closed error variants returned by headless offline MCAD bridge operations.
#[derive(Debug, Error)]
pub enum McadBridgeError {
    /// Underlying filesystem staging, path hygiene, or isolated process error from `owo-cad-fs`.
    #[error("filesystem or process isolation error: {0}")]
    Fs(#[from] CadFsError),

    /// Caller request or bridge configuration failed pre-flight validation before spawning.
    #[error("invalid MCAD bridge request: {reason}")]
    InvalidRequest {
        /// Plain-English description of the invalid argument or configuration field.
        reason: String,
    },

    /// Python bridge returned a structured JSON error payload (`{"ok": false, ...}`).
    #[error("MCAD bridge error [{error_code}]: {message}")]
    BridgeError {
        /// Machine-readable error code emitted by `mcad_bridge.py` or `bambu_3mf.py`.
        error_code: String,
        /// Plain-English failure message emitted by the Python bridge.
        message: String,
        /// Child process exit status code, if available.
        exit_code: Option<i32>,
        /// Captured standard error output for diagnostic context.
        stderr: String,
    },

    /// Subprocess exited non-zero without a structured bridge error payload.
    #[error("MCAD subprocess failed (exit={exit_code:?}, signal={signal:?}): {stderr}")]
    ProcessFailed {
        /// Child process exit code when terminated normally.
        exit_code: Option<i32>,
        /// Terminating POSIX signal when killed by a signal.
        signal: Option<i32>,
        /// Captured standard error output from the failed subprocess.
        stderr: String,
    },

    /// Subprocess returned stdout that could not be parsed as the expected JSON response schema.
    #[error("invalid MCAD bridge JSON response: {reason}")]
    InvalidResponse {
        /// Parse or schema validation error description.
        reason: String,
        /// Raw UTF-8 (lossy) stdout returned by the subprocess.
        raw_stdout: String,
        /// Captured standard error output for diagnostic context.
        stderr: String,
    },

    /// Subprocess exceeded the configured wall-clock timeout and its process group was killed.
    #[error("MCAD bridge timed out after {timeout_ms} ms")]
    TimedOut {
        /// Configured wall-clock timeout budget in milliseconds.
        timeout_ms: u64,
    },
}

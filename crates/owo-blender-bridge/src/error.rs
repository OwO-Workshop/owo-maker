//! Typed domain error definitions for `owo-blender-bridge`.

use std::path::PathBuf;

use owo_cad_fs::CadFsError;
use thiserror::Error;

/// Convenience result alias returning [`BlenderBridgeError`].
pub type BlenderBridgeResult<T> = Result<T, BlenderBridgeError>;

/// Fail-closed error variants returned by Blender discovery, job validation, and execution.
#[derive(Debug, Error)]
pub enum BlenderBridgeError {
    /// No executable Blender binary was found across all configured search locations.
    #[error("Blender executable not found (searched: {})", searched_locations.join(", "))]
    BlenderNotFound {
        /// Ordered list of locations checked during binary resolution.
        searched_locations: Vec<String>,
    },

    /// Discovered Blender binary failed version parsing or is older than the required `5.2` LTS baseline.
    #[error(
        "unsupported Blender version `{found}` (minimum required: {minimum_major}.{minimum_minor})"
    )]
    UnsupportedBlenderVersion {
        /// Raw version output or description observed from `Blender --version`.
        found: String,
        /// Minimum required major version number.
        minimum_major: u32,
        /// Minimum required minor version number.
        minimum_minor: u32,
    },

    /// Caller-supplied job specification failed pre-flight validation before staging.
    #[error("invalid Blender job specification: {reason}")]
    InvalidJobSpec {
        /// Plain-English explanation of which field failed validation.
        reason: String,
    },

    /// Configured `headless_runner.py` script path does not exist or is not a regular file.
    #[error("headless Blender runner script not found at `{}`", path.display())]
    MissingRunnerScript {
        /// Expected runner script path.
        path: PathBuf,
    },

    /// Underlying filesystem staging, path hygiene, or isolated subprocess error from `owo-cad-fs`.
    #[error("staging or subprocess isolation error: {0}")]
    Staging(#[from] CadFsError),

    /// JSON serialization of the job manifest or deserialization of the runner report failed.
    #[error("JSON {context} failed: {source}")]
    Serialization {
        /// Operation label (`"job manifest serialization"` or `"report deserialization"`).
        context: &'static str,
        /// Underlying `serde_json` error.
        #[source]
        source: serde_json::Error,
    },

    /// Headless Blender exited with a non-zero exit code or terminating signal.
    #[error(
        "headless Blender execution failed (exit_code={exit_code:?}, signal={signal:?}): {stderr_excerpt}"
    )]
    ExecutionFailed {
        /// Process exit code if terminated normally.
        exit_code: Option<i32>,
        /// POSIX signal number if terminated by signal.
        signal: Option<i32>,
        /// Bounded UTF-8 excerpt of stderr/stdout diagnostics.
        stderr_excerpt: String,
    },

    /// Headless Blender exited `0` without atomically writing the expected `report.json` file.
    #[error("headless Blender exited cleanly but did not write report `{}`", path.display())]
    MissingReport {
        /// Expected staged report path.
        path: PathBuf,
    },

    /// Parsed JSON report carried an unexpected `schema_version`.
    #[error("unsupported Blender report schema version `{found}` (expected `{expected}`)")]
    UnsupportedReportSchema {
        /// Schema version found in the emitted report.
        found: String,
        /// Schema version expected by this crate.
        expected: &'static str,
    },
}

//! Typed error hierarchy for `owo-kicad-compiler` (`RULE-025`, zero `unwrap`/`expect`/`panic`).

use std::path::PathBuf;

use owo_cad_fs::CadFsError;
use thiserror::Error;

/// Result alias for `owo-kicad-compiler` operations.
pub type KicadCompilerResult<T> = Result<T, KicadCompilerError>;

/// Errors returned by serialized `kicad-cli` operations and PCBWay CAM normalization.
#[derive(Debug, Error)]
pub enum KicadCompilerError {
    /// Underlying fail-closed staging, path-hygiene, or subprocess isolation failure.
    #[error(transparent)]
    CadFs(#[from] CadFsError),

    /// `kicad-cli` executable could not be found in any configured location.
    #[error("kicad-cli executable not found; searched: {}", searched_locations.join(", "))]
    BinaryNotFound {
        /// Ordered list of candidate paths or search origins inspected.
        searched_locations: Vec<String>,
    },

    /// Discovered `kicad-cli` version does not satisfy the required major version (`10.x`).
    #[error("unsupported kicad-cli version `{found}`; required major version {required_major}.x")]
    UnsupportedVersion {
        /// Raw version string reported by `kicad-cli version`.
        found: String,
        /// Required major version (`10`).
        required_major: u32,
    },

    /// `kicad-cli` exited with an unexpected status code or terminating signal.
    #[error(
        "kicad-cli `{operation}` failed (exit={exit_code:?}, signal={signal:?}): {stderr_excerpt}"
    )]
    CommandFailed {
        /// Logical operation name (e.g., `"sch erc"`, `"pcb drc"`).
        operation: &'static str,
        /// Process exit code, if exited normally.
        exit_code: Option<i32>,
        /// Terminating POSIX signal, if killed by signal.
        signal: Option<i32>,
        /// Bounded diagnostic excerpt prioritizing stderr over stdout.
        stderr_excerpt: String,
    },

    /// Structured JSON output written to `-o <staged_file>` could not be deserialized.
    #[error("failed to parse JSON output from kicad-cli `{operation}`: {source}")]
    InvalidOutputJson {
        /// Logical operation name whose `-o` JSON failed to parse.
        operation: &'static str,
        /// Underlying JSON deserialization error.
        #[source]
        source: serde_json::Error,
    },

    /// Caller supplied an invalid input path, board prefix, or option value.
    #[error("invalid kicad compiler input: {reason}")]
    InvalidInput {
        /// Plain-English validation failure reason.
        reason: String,
    },

    /// Expected output file was not produced by `kicad-cli` or was empty (zero bytes).
    #[error("kicad-cli `{operation}` did not produce non-empty output `{}`", expected.display())]
    MissingOutputArtifact {
        /// Logical operation name.
        operation: &'static str,
        /// Expected artifact path.
        expected: PathBuf,
    },

    /// Board file changed, vanished, or became a symlink after `pcb drc --refill-zones --save-board`.
    #[error("refilled board witness is stale for `{}`: {reason}", path.display())]
    StaleBoardWitness {
        /// Path of the board referenced by the stale witness.
        path: PathBuf,
        /// Plain-English reason why the witness no longer matches disk state.
        reason: String,
    },

    /// PCBWay Gerber/drill/FAB-NOTES normalization encountered a missing layer, empty file, or bad name.
    #[error("PCBWay CAM normalization failed: {reason}")]
    CamNormalization {
        /// Plain-English normalization failure reason.
        reason: String,
    },

    /// BOM-driven CPL parity check failed (`cpl_designators != bom_smt_hybrid_designators`).
    #[error(
        "BOM/CPL parity mismatch (missing_in_cpl={missing_in_cpl:?}, extra_in_cpl={extra_in_cpl:?}, duplicate_in_cpl={duplicate_in_cpl:?})"
    )]
    CplParityMismatch {
        /// BOM SMT/Hybrid designators missing from the KiCad position file.
        missing_in_cpl: Vec<String>,
        /// Position file designators absent from the BOM entirely.
        extra_in_cpl: Vec<String>,
        /// Duplicate designators encountered in the position file.
        duplicate_in_cpl: Vec<String>,
    },

    /// CSV parsing or column normalization failed.
    #[error("CSV parse error in {context}: {reason}")]
    CsvParse {
        /// Logical CSV source name (e.g., `"kicad pos CSV"`).
        context: &'static str,
        /// Plain-English parse error detail.
        reason: String,
    },

    /// Deterministic flat ZIP archive construction failed.
    #[error("ZIP archive error: {reason}")]
    ZipArchive {
        /// Plain-English ZIP construction error detail.
        reason: String,
    },

    /// Filesystem I/O failure with plain-English context.
    #[error("I/O error while {context}: {source}")]
    Io {
        /// Plain-English operation description.
        context: &'static str,
        /// Underlying OS I/O error.
        #[source]
        source: std::io::Error,
    },
}

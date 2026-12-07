//! Typed fail-closed error definitions for `owo-fab-pack`.

use std::fmt;
use std::path::PathBuf;

use owo_blender_bridge::BlenderBridgeError;
use owo_cad_fs::CadFsError;
use owo_kicad_compiler::KicadCompilerError;
use owo_mcad_bridge::McadBridgeError;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Summary of an open blocking gate that halted a `--production-release` build.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockingGateSummary {
    /// Declarative gate identifier from `hardware/release-gates.toml`.
    pub id: String,
    /// Tracking GitHub issue number (e.g., `22` for Gate 1 caliper freeze).
    pub issue: u64,
    /// Human-readable gate title.
    pub title: String,
}

impl fmt::Display for BlockingGateSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} (#{} — {})", self.id, self.issue, self.title)
    }
}

/// Detail of a single banned MPN detected during BOM inspection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BannedMpnViolation {
    /// Reference designators on the offending BOM line.
    pub designators: Vec<String>,
    /// Raw MPN value present in the BOM.
    pub mpn: String,
    /// Plain-English engineering reason and locked replacement MPN.
    pub reason: String,
}

impl fmt::Display for BannedMpnViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}] MPN `{}` banned: {}",
            self.designators.join(", "),
            self.mpn,
            self.reason
        )
    }
}

/// Formats a list of `Display` items separated by `"; "` for concise error messages.
fn join_display<T: fmt::Display>(items: &[T]) -> String {
    items
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("; ")
}

/// Error returned by `owo-fab-pack` validation and release packaging operations.
#[derive(Debug, Error)]
pub enum FabPackError {
    /// Production release was aborted because one or more blocking gates in `release-gates.toml` are open.
    #[error(
        "production release blocked by open release gate(s): {}",
        join_display(.gates)
    )]
    GateBlocked {
        /// Every open gate with `blocks_production_release = true`.
        gates: Vec<BlockingGateSummary>,
    },

    /// `hardware/release-gates.toml` could not be parsed or violated schema invariants.
    #[error("invalid release gates file `{path}`: {reason}")]
    InvalidGatesConfig {
        /// Path to the invalid gates TOML file.
        path: PathBuf,
        /// Plain-English validation or parse failure detail.
        reason: String,
    },

    /// A mandatory ECAD or Blender pre-flight verification gate failed.
    #[error("pre-flight gate `{gate}` failed: {}", .details.join("; "))]
    PreflightFailed {
        /// Pre-flight gate identifier (e.g., `"ecad"`, `"blender_printability"`).
        gate: &'static str,
        /// Specific failing checks or violation counts.
        details: Vec<String>,
    },

    /// One or more banned MPNs were detected in the BOM.
    #[error(
        "banned MPN(s) detected in BOM: {}",
        join_display(.violations)
    )]
    BannedMpnDetected {
        /// All banned MPN violations discovered across the BOM.
        violations: Vec<BannedMpnViolation>,
    },

    /// `FAB-NOTES.txt` violated the negation-aware Black & Gold finish lock.
    #[error("Black & Gold finish lock failed for `{source_label}`: {}", .errors.join("; "))]
    FinishLockViolation {
        /// Label of the checked fabrication notes source.
        source_label: String,
        /// Specific finish lock violations detected.
        errors: Vec<String>,
    },

    /// BOM SMT+Hybrid designators did not match CPL designators 1:1.
    #[error(
        "strict BOM/CPL parity failed (missing_in_cpl={missing_in_cpl:?}, extra_in_cpl={extra_in_cpl:?}, duplicate_in_cpl={duplicate_in_cpl:?})"
    )]
    CplParityViolation {
        /// SMT/Hybrid BOM designators absent from the CPL.
        missing_in_cpl: Vec<String>,
        /// Extra/THT/DNP/unknown designators present in the CPL.
        extra_in_cpl: Vec<String>,
        /// Duplicate designators present in the CPL.
        duplicate_in_cpl: Vec<String>,
    },

    /// Output release directory violated PCBWay or Bambu layout invariants (top-level ZIP, 0-byte file, missing deliverable).
    #[error("release package layout violation: {reason}")]
    PackageLayoutViolation {
        /// Plain-English description of the layout defect.
        reason: String,
    },

    /// Final `validate_pcbway_package.py` validation gate exited non-zero or lacked `GREEN:`.
    #[error(
        "validate_pcbway_package.py failed (exit={exit_code:?}, signal={signal:?}): {stderr_excerpt}"
    )]
    ValidatorFailed {
        /// Exit code returned by the validator subprocess, if any.
        exit_code: Option<i32>,
        /// Terminating POSIX signal, if killed by signal.
        signal: Option<i32>,
        /// Bounded stdout excerpt captured from the validator.
        stdout_excerpt: String,
        /// Bounded stderr excerpt captured from the validator.
        stderr_excerpt: String,
    },

    /// Optional `BambuStudio` CLI binary was present on disk but failed during `--slice 0 --export-3mf`.
    #[error(
        "BambuStudio CLI `{binary}` failed (exit={exit_code:?}, signal={signal:?}): {stderr_excerpt}"
    )]
    BambuSlicerFailed {
        /// Resolved `BambuStudio` CLI executable path.
        binary: PathBuf,
        /// Exit code returned by the slicer, if any.
        exit_code: Option<i32>,
        /// Terminating POSIX signal, if killed by signal.
        signal: Option<i32>,
        /// Bounded stderr excerpt captured from the slicer.
        stderr_excerpt: String,
    },

    /// Caller passed an invalid or incomplete packaging request.
    #[error("invalid fab-pack request: {reason}")]
    InvalidRequest {
        /// Plain-English explanation of the invalid request field.
        reason: String,
    },

    /// Filesystem staging, path-hygiene, or isolated subprocess primitive failed.
    #[error(transparent)]
    CadFs(#[from] CadFsError),

    /// Upstream KiCad 10 compiler or PCBWay CAM normalizer failed.
    #[error(transparent)]
    Kicad(#[from] KicadCompilerError),

    /// Upstream MCAD `build123d` / Bambu `.3mf` bridge failed.
    #[error(transparent)]
    Mcad(#[from] McadBridgeError),

    /// Upstream headless Blender 5.2 LTS verification bridge failed.
    #[error(transparent)]
    Blender(#[from] BlenderBridgeError),

    /// Local filesystem I/O failure with plain-English context.
    #[error("I/O error during {context}: {source}")]
    Io {
        /// Operation that failed.
        context: &'static str,
        /// Underlying OS error.
        #[source]
        source: std::io::Error,
    },

    /// JSON serialization or deserialization error.
    #[error("JSON serialization error during {context}: {source}")]
    Serialization {
        /// Operation that failed.
        context: &'static str,
        /// Underlying serde JSON error.
        #[source]
        source: serde_json::Error,
    },
}

/// Convenience result alias for `owo-fab-pack`.
pub type FabPackResult<T> = Result<T, FabPackError>;

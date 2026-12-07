//! Typed domain error definitions for `owo-route` (`RULE-025`, `PROG-069`).

use owo_cad_core::CadCoreError;
use owo_cad_core::units::PointMm;
use owo_cad_fs::CadFsError;
use thiserror::Error;

use crate::spec::RoutingStage;

/// Typed result alias returned by all fallible `owo-route` operations.
pub type RouteResult<T> = Result<T, RouteError>;

/// Domain errors produced by schema validation, 3-stage routing, lockfile replay, and emission.
#[derive(Debug, Error)]
pub enum RouteError {
    /// Failed to parse a `layout.toml` document.
    #[error("failed to parse layout.toml: {message}")]
    TomlParse {
        /// Human-readable parse failure summary.
        message: String,
        /// Underlying TOML parser error.
        #[source]
        source: toml::de::Error,
    },

    /// Failed to serialize or deserialize JSON (such as `layout.lock.json`).
    #[error("JSON error while {context}: {source}")]
    Json {
        /// Operation context describing what was being serialized or parsed.
        context: String,
        /// Underlying JSON error.
        #[source]
        source: serde_json::Error,
    },

    /// A declarative `layout.toml` field violated a structural constraint.
    #[error("invalid layout.toml field `{field}`: {reason}")]
    SchemaValidation {
        /// Dot-delimited schema field path.
        field: String,
        /// Explanation of the constraint violation.
        reason: String,
    },

    /// Two locked component courtyards overlap on the same board face.
    #[error("overlapping locked courtyards between `{component_a}` and `{component_b}`")]
    CourtyardOverlap {
        /// Reference designator of the first component.
        component_a: String,
        /// Reference designator of the second component.
        component_b: String,
    },

    /// A component pad falls outside the board outline or violates edge clearance.
    #[error(
        "pad `{refdes}.{pad}` at ({:.3}, {:.3}) is out of bounds or violates edge clearance",
        at.x,
        at.y
    )]
    PadOutOfBounds {
        /// Component reference designator.
        refdes: String,
        /// Pad number on the component.
        pad: String,
        /// World-space pad center in millimeters.
        at: PointMm,
    },

    /// A PCBWay 4-layer DFM minimum (track width, clearance, drill, annular ring, edge clearance) was violated.
    #[error("PCBWay DFM violation ({rule}): {detail}")]
    DfmViolation {
        /// Violated DFM rule name.
        rule: String,
        /// Quantitative explanation of the violation.
        detail: String,
    },

    /// A net could not be legally routed within the stage constraints and iteration budget.
    #[error("net `{net}` is unroutable in {stage:?}: {reason}")]
    Unroutable {
        /// Name of the net that failed to route.
        net: String,
        /// Routing stage where the failure occurred.
        stage: RoutingStage,
        /// Root cause explanation.
        reason: String,
    },

    /// A differential pair exceeded its maximum allowed intra-pair length skew after trombone tuning.
    #[error(
        "differential pair `{pair_name}` skew {actual_skew_mm:.4} mm exceeds max {max_skew_mm:.4} mm"
    )]
    DiffPairSkewExceeded {
        /// Declared differential pair identifier.
        pair_name: String,
        /// Achieved length delta in millimeters.
        actual_skew_mm: f64,
        /// Maximum permitted skew in millimeters.
        max_skew_mm: f64,
    },

    /// A routed board breached the mandatory `>= 135 deg` octilinear corner invariant.
    #[error(
        "routed board violated zero-90-deg invariant: min_bend_angle_deg={min_angle_deg:.3} < 135.0"
    )]
    AngleInvariantViolated {
        /// Smallest interior bend angle observed in degrees.
        min_angle_deg: f64,
    },

    /// The routed board failed the `owo-cad-core` 7-Rule schematic & PCB lint gate.
    #[error("routed board failed OwO 7-Rule lint with {error_count} error(s): {summary}")]
    LintFailed {
        /// Count of `LintSeverity::Error` findings.
        error_count: usize,
        /// Concise concatenated finding codes/messages.
        summary: String,
    },

    /// A `layout.lock.json` file was corrupt, incompatible, or failed integrity validation.
    #[error("invalid layout.lock.json: {reason}")]
    LockfileInvalid {
        /// Reason the lockfile was rejected.
        reason: String,
    },

    /// Upstream `owo-cad-core` IR or KiCad emission error.
    #[error(transparent)]
    Core(#[from] CadCoreError),

    /// Upstream `owo-cad-fs` atomic filesystem staging error.
    #[error(transparent)]
    Fs(#[from] CadFsError),
}

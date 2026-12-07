//! Deterministic sorted `layout.lock.json` schema, serialization, and Stage 1/2 replay helpers.

use std::collections::BTreeMap;

use owo_cad_core::ir::{CopperLayer, CopperZone, TrackSegment, ViaDef};
use owo_cad_core::units::PointMm;
use serde::{Deserialize, Serialize};

use crate::error::{RouteError, RouteResult};
use crate::spec::RoutingStage;

/// Current schema version emitted in `layout.lock.json`.
pub const LOCKFILE_SCHEMA_VERSION: u32 = 1;

/// Locked physical placement record stored in `layout.lock.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LockedPlacement {
    /// World-space placement center in millimeters.
    pub at: PointMm,
    /// Placement rotation angle in degrees.
    pub angle_deg: f64,
    /// Board side (`FrontCu` or `BackCu`).
    pub layer: CopperLayer,
    /// Footprint name in `OwO-Custom-Parts`.
    pub footprint_name: String,
    /// Whether placement is locked.
    pub locked: bool,
}

/// Deterministic world-space pad anchor signature recorded per net for fail-closed lockfile replay.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LockedPadAnchor {
    /// Component reference designator owning this pad.
    pub refdes: String,
    /// Pad number on the component.
    pub pad_number: String,
    /// World-space pad center in millimeters.
    pub center: PointMm,
    /// Copper layers on which this pad accepts copper connections.
    pub connectable_layers: Vec<CopperLayer>,
}

/// Deterministic routed copper record for one electrical net.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LockedNetRoute {
    /// Routing stage that produced and owns this net's copper.
    pub stage: RoutingStage,
    /// Nominal trace width in millimeters used when routing this net.
    #[serde(default)]
    pub width_mm: f64,
    /// Nominal via pad outer diameter in millimeters configured for this net.
    #[serde(default)]
    pub via_size_mm: f64,
    /// Nominal via drill diameter in millimeters configured for this net.
    #[serde(default)]
    pub via_drill_mm: f64,
    /// Sorted world-space pad anchors belonging to this net at lock time.
    #[serde(default)]
    pub pad_anchors: Vec<LockedPadAnchor>,
    /// Ordered copper track segments for this net.
    pub segments: Vec<TrackSegment>,
    /// Ordered copper vias for this net.
    pub vias: Vec<ViaDef>,
    /// Total routed copper path length in millimeters.
    pub length_mm: f64,
}

/// Quantitative routing quality and convergence metrics recorded in `layout.lock.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct RoutingMetrics {
    /// Minimum interior bend angle in degrees observed across all track vertices.
    pub min_bend_angle_deg: Option<f64>,
    /// Maximum intra-pair differential skew in millimeters across all differential pairs.
    pub max_diff_pair_skew_mm: f64,
    /// Per-differential-pair achieved skew in millimeters, sorted by pair name.
    pub diff_pair_skews_mm: BTreeMap<String, f64>,
    /// Per-bus-group achieved length spread in millimeters, sorted by bus name.
    pub bus_skews_mm: BTreeMap<String, f64>,
    /// Number of Stage 3 PathFinder iterations executed (`0` if no Stage 3 nets).
    pub iterations: u32,
    /// Number of Stage 1 copper track segments.
    pub stage1_segments: usize,
    /// Number of Stage 2 copper track segments.
    pub stage2_segments: usize,
    /// Number of Stage 3 copper track segments.
    pub stage3_segments: usize,
    /// Total plated vias placed across all stages.
    pub total_vias: usize,
    /// Total copper trace length in millimeters across all stages.
    pub total_track_length_mm: f64,
}

/// Deterministic `layout.lock.json` document emitted by `owo-route`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LayoutLockfile {
    /// Lockfile schema version (`LOCKFILE_SCHEMA_VERSION`).
    pub schema_version: u32,
    /// KiCad project name.
    pub project_name: String,
    /// Lowercase hex SHA-256 digest of the input `layout.toml`.
    pub layout_toml_sha256: String,
    /// Deterministic placement map keyed by reference designator.
    pub placements: BTreeMap<String, LockedPlacement>,
    /// Deterministic routed net map keyed by net name.
    pub routes: BTreeMap<String, LockedNetRoute>,
    /// Deterministic sorted list of copper pour zones.
    pub zones: Vec<CopperZone>,
    /// Routing quality, angle, skew, and PathFinder convergence metrics.
    pub metrics: RoutingMetrics,
}

impl LayoutLockfile {
    /// Serializes this lockfile as deterministic, pretty-printed JSON with a trailing newline.
    pub fn to_deterministic_json(&self) -> RouteResult<String> {
        let mut out = serde_json::to_string_pretty(self).map_err(|source| RouteError::Json {
            context: "serializing layout.lock.json".to_owned(),
            source,
        })?;
        out.push('\n');
        Ok(out)
    }

    /// Parses and validates a `LayoutLockfile` from JSON text.
    pub fn from_json_str(json: &str) -> RouteResult<Self> {
        let parsed: Self = serde_json::from_str(json).map_err(|source| RouteError::Json {
            context: "parsing layout.lock.json".to_owned(),
            source,
        })?;
        if parsed.schema_version != LOCKFILE_SCHEMA_VERSION {
            return Err(RouteError::LockfileInvalid {
                reason: format!(
                    "unsupported layout.lock.json schema_version {} (expected {LOCKFILE_SCHEMA_VERSION})",
                    parsed.schema_version
                ),
            });
        }
        Ok(parsed)
    }
}

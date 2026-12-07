//! Pure-Rust deterministic 3-stage octilinear PCB router and `layout.lock.json` generator.
//!
//! Enforces `AGENTS.md` Rules 1–4 by construction:
//! - Stage 1 locks the unbroken `In1.Cu` (`L2`) `GND` reference plane, `In2.Cu` power zones,
//!   decoupling connections, and short return vias, freezing all Stage 1 copper against rip-up.
//! - Stage 2 routes coupled `90 Ohm` differential pairs (with `45 deg` trombone skew matching)
//!   and high-speed buses, freezing all Stage 2 copper against rip-up.
//! - Stage 3 routes remaining low-speed IOs via deterministic negotiated-congestion PathFinder
//!   rip-up and reroute with strictly zero `90 deg` bends (`>= 135 deg` interior angles).

#![forbid(unsafe_code)]

pub(crate) mod design_builder;
pub(crate) mod diff_pair;
pub mod emit;
pub mod error;
pub(crate) mod geom;
pub mod lockfile;
pub(crate) mod obstacles;
pub mod router;
pub(crate) mod sha256;
pub mod spec;

pub use emit::{RoutedArtifacts, WrittenProjectPaths, emit_routed_artifacts, write_routed_project};
pub use error::{RouteError, RouteResult};
pub use lockfile::{
    LOCKFILE_SCHEMA_VERSION, LayoutLockfile, LockedNetRoute, LockedPadAnchor, LockedPlacement,
    RoutingMetrics,
};
pub use router::{RouteOutput, route_layout, route_layout_toml};
pub use spec::{
    BoardSpec, BusGroupSpec, ComponentPadSpec, ComponentSpec, DiffPairSpec, KeepoutSpec,
    LayoutSpec, NetClassSpec, NetSpec, PowerZoneSpec, RoutingStage, StackupSpec,
};

//! Board obstacle model, octilinear `Dir8` transitions, off-grid `135 deg` doglegs, and exact clearance checks.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};

use owo_cad_core::ir::{CopperLayer, CopperZone, PadKind, TrackSegment, ViaDef};
use owo_cad_core::units::{
    PointMm, RectMm, interior_angle_deg, point_in_polygon, point_to_segment_distance_mm,
    polygons_overlap,
};

use crate::geom::{
    COINCIDENT_EPS_MM, MIN_VALID_BEND_ANGLE_DEG, expand_rect, pad_occupies_copper_layer,
    point_to_polygon_boundary_distance_mm, point_to_polygon_distance_mm, polygon_bounds,
    polyline_length_mm, rects_strictly_overlap, round_point_mm,
    segment_to_polygon_boundary_distance_mm, segment_to_polygon_distance_mm,
    segment_to_segment_distance_mm, simplify_collinear_polyline,
};
use crate::spec::LayoutSpec;

/// Safety margin in millimeters added to exact clearance checks so KiCad 10 DRC passes with zero boundary hits.
pub const CLEARANCE_SAFETY_EPS_MM: f64 = 0.02;
/// KiCad 10 `.kicad_pro` minimum copper-to-drill-hole clearance in millimeters.
pub const KICAD_MIN_HOLE_CLEARANCE_MM: f64 = 0.15;
/// KiCad 10 `.kicad_pro` minimum drill-to-drill edge spacing in millimeters.
pub const KICAD_MIN_HOLE_TO_HOLE_MM: f64 = 0.25;
/// Minimum allowed segment length in millimeters for off-grid dogleg sub-segments.
const MIN_DOGLEG_SEG_MM: f64 = 0.04;
/// Grid search radius (in grid cells) around an off-grid pad center for entry/exit doglegs.
const PAD_ENTRY_GRID_RADIUS: i32 = 6;
/// Reduced grid search radius (in grid cells) when a forced heading constrains the anchor.
const FORCED_DIR_GRID_RADIUS: i32 = 2;
/// Fixed-point cost scale (10,000 units = 1 mm) for exact deterministic `BinaryHeap` ordering.
const COST_SCALE: f64 = 10_000.0;
/// Turn penalty in grid pitches for a 45-degree bend (encourages straight runs per `AGENTS.md` Rule 2).
const TURN_45_PENALTY_PITCHES: f64 = 0.35;
/// Layer-change via penalty in grid pitches (avoids unnecessary vias per `AGENTS.md` Rule 2).
const VIA_PENALTY_PITCHES: f64 = 8.0;
/// Minimum cosine alignment for matching a segment vector to one of the 8 octilinear headings.
const OCTILINEAR_UNIT_COS_MIN: f64 = 0.9995;
/// Minimum standoff in millimeters from a same-net SMD pad edge when dropping a via (avoids via-in-pad).
const SAME_NET_SMD_VIA_STANDOFF_MM: f64 = 0.10;
/// Minimum clearance in millimeters between non-adjacent same-net segments to prevent accidental T-junctions.
const SAME_NET_SEPARATION_TOL_MM: f64 = 0.05;
/// Maximum A* node expansions per single pin-to-pin search to guarantee bounded runtime.
const MAX_ASTAR_EXPANSIONS: usize = 250_000;

/// Eight canonical octilinear grid step vectors `(dx, dy)` in KiCad Y-down coordinates.
pub const DIR8_DELTA: [(i32, i32); 8] = [
    (1, 0),
    (1, 1),
    (0, 1),
    (-1, 1),
    (-1, 0),
    (-1, -1),
    (0, -1),
    (1, -1),
];

/// Unit direction vectors corresponding to [`DIR8_DELTA`].
pub const DIR8_UNIT: [(f64, f64); 8] = [
    (1.0, 0.0),
    (
        std::f64::consts::FRAC_1_SQRT_2,
        std::f64::consts::FRAC_1_SQRT_2,
    ),
    (0.0, 1.0),
    (
        -std::f64::consts::FRAC_1_SQRT_2,
        std::f64::consts::FRAC_1_SQRT_2,
    ),
    (-1.0, 0.0),
    (
        -std::f64::consts::FRAC_1_SQRT_2,
        -std::f64::consts::FRAC_1_SQRT_2,
    ),
    (0.0, -1.0),
    (
        std::f64::consts::FRAC_1_SQRT_2,
        -std::f64::consts::FRAC_1_SQRT_2,
    ),
];

/// Returns the step length multiplier (`1.0` cardinal, `sqrt(2)` diagonal) for direction `dir`.
#[must_use]
pub const fn dir8_step_multiplier(dir: u8) -> f64 {
    if dir.is_multiple_of(2) {
        1.0
    } else {
        std::f64::consts::SQRT_2
    }
}

/// Returns the shortest angular step distance (`0..=4` in 45-degree increments) between two `Dir8` headings.
#[must_use]
pub const fn dir8_turn_steps(a: u8, b: u8) -> u8 {
    let diff = (b + 8 - a) % 8;
    if diff <= 4 { diff } else { 8 - diff }
}

/// Returns the exact octilinear heading `0..8` of segment `a -> b`, or `None` if non-octilinear or zero-length.
#[must_use]
pub fn octilinear_dir(a: PointMm, b: PointMm) -> Option<u8> {
    let dx = b.x - a.x;
    let dy = b.y - a.y;
    let len = dx.hypot(dy);
    if len <= COINCIDENT_EPS_MM {
        return None;
    }
    let ux = dx / len;
    let uy = dy / len;
    for (idx, &(tx, ty)) in DIR8_UNIT.iter().enumerate() {
        if (ux * tx + uy * ty) >= OCTILINEAR_UNIT_COS_MIN {
            return Some(idx as u8);
        }
    }
    None
}

/// Generates 1- or 2-segment exact octilinear doglegs connecting `from` to `to` with strictly `135 deg` bends.
#[must_use]
pub fn octilinear_doglegs(from: PointMm, to: PointMm) -> Vec<Vec<PointMm>> {
    let from = round_point_mm(from);
    let to = round_point_mm(to);
    let dx = to.x - from.x;
    let dy = to.y - from.y;
    let ax = dx.abs();
    let ay = dy.abs();

    if ax <= COINCIDENT_EPS_MM && ay <= COINCIDENT_EPS_MM {
        return vec![vec![from]];
    }
    if ax <= COINCIDENT_EPS_MM || ay <= COINCIDENT_EPS_MM || (ax - ay).abs() <= COINCIDENT_EPS_MM {
        if ax.hypot(ay) >= MIN_DOGLEG_SEG_MM {
            return vec![vec![from, to]];
        }
        return Vec::new();
    }

    let diag = ax.min(ay);
    let straight = (ax - ay).abs();
    if diag < MIN_DOGLEG_SEG_MM || straight < MIN_DOGLEG_SEG_MM {
        return Vec::new();
    }

    let sx = dx.signum();
    let sy = dy.signum();

    let mid_diag_first = round_point_mm(PointMm::new(from.x + sx * diag, from.y + sy * diag));
    let mid_cardinal_first = if ax > ay {
        round_point_mm(PointMm::new(from.x + sx * straight, from.y))
    } else {
        round_point_mm(PointMm::new(from.x, from.y + sy * straight))
    };

    vec![
        vec![from, mid_diag_first, to],
        vec![from, mid_cardinal_first, to],
    ]
}

/// World-space pad geometry cached for fast exact clearance verification.
#[derive(Debug, Clone)]
pub struct WorldPad {
    /// Owning component reference designator.
    pub refdes: String,
    /// Pad number on the component.
    pub number: String,
    /// Connected net name (`None` for unconnected/NPTH pads).
    pub net: Option<String>,
    /// World-space pad center in millimeters.
    pub center: PointMm,
    /// World-space 4-vertex copper polygon in millimeters.
    pub polygon: Vec<PointMm>,
    /// Axis-aligned bounding box of `polygon`.
    pub bbox: RectMm,
    /// Pad technology (`Smd`, `ThruHole`, `NpThruHole`).
    pub kind: PadKind,
    /// Optional drill diameter in millimeters.
    pub drill_mm: Option<f64>,
    /// Component mounting layer (`FrontCu` or `BackCu`).
    pub comp_layer: CopperLayer,
    /// Resolved KiCad pad layer strings.
    pub layers: Vec<String>,
}

impl WorldPad {
    /// Returns `true` if this pad places copper or a hole on `layer`.
    #[must_use]
    pub fn occupies_layer(&self, layer: CopperLayer) -> bool {
        pad_occupies_copper_layer(self.kind, &self.layers, self.comp_layer, layer)
    }

    /// Returns the non-`In1.Cu` copper layers on which a trace may legally connect to this pad.
    #[must_use]
    pub fn connectable_layers(&self) -> Vec<CopperLayer> {
        if self.kind == PadKind::NpThruHole {
            return Vec::new();
        }
        [
            CopperLayer::FrontCu,
            CopperLayer::Inner2Cu,
            CopperLayer::BackCu,
        ]
        .into_iter()
        .filter(|&layer| self.occupies_layer(layer))
        .collect()
    }
}

/// Resolved rule-area keepout zone cached with bounding box for fast rejection.
#[derive(Debug, Clone)]
pub struct ResolvedKeepout {
    /// Copper layers restricted by this keepout.
    pub layers: BTreeSet<CopperLayer>,
    /// Keepout boundary polygon vertices.
    pub polygon: Vec<PointMm>,
    /// Axis-aligned bounding box of `polygon`.
    pub bbox: RectMm,
    /// Whether tracks are forbidden inside this keepout.
    pub disallow_tracks: bool,
    /// Whether vias are forbidden inside this keepout.
    pub disallow_vias: bool,
}

/// Committed copper track segment with clearance metadata and cached bounding box.
#[derive(Debug, Clone)]
pub struct CommittedTrack {
    /// Underlying KiCad track segment.
    pub segment: TrackSegment,
    /// Net-class clearance requirement in millimeters.
    pub clearance_mm: f64,
    /// Axis-aligned bounding box of the segment centerline.
    pub bbox: RectMm,
}

impl CommittedTrack {
    /// Wraps a [`TrackSegment`] with its clearance requirement and precomputed AABB.
    #[must_use]
    pub fn new(segment: TrackSegment, clearance_mm: f64) -> Self {
        let bbox = RectMm::new(
            segment.start.x,
            segment.start.y,
            segment.end.x,
            segment.end.y,
        );
        Self {
            segment,
            clearance_mm,
            bbox,
        }
    }
}

/// Committed plated copper via with clearance metadata.
#[derive(Debug, Clone)]
pub struct CommittedVia {
    /// Underlying KiCad via definition.
    pub via: ViaDef,
    /// Net-class clearance requirement in millimeters.
    pub clearance_mm: f64,
}

/// Borrowed view of immutable committed tracks and vias acting as hard routing obstacles.
#[derive(Debug, Clone, Copy)]
pub struct HardObstacles<'a> {
    /// Committed hard copper track segments.
    pub tracks: &'a [CommittedTrack],
    /// Committed hard plated vias.
    pub vias: &'a [CommittedVia],
}

/// Geometry of a candidate copper track segment checked against board and hard copper obstacles.
#[derive(Debug, Clone, Copy)]
pub struct SegmentCheck<'a> {
    /// Net name carried by the candidate segment.
    pub net: &'a str,
    /// Copper layer carrying the candidate segment.
    pub layer: CopperLayer,
    /// Segment start coordinate in millimeters.
    pub start: PointMm,
    /// Segment end coordinate in millimeters.
    pub end: PointMm,
    /// Trace width in millimeters.
    pub width_mm: f64,
    /// Copper-to-copper clearance requirement in millimeters.
    pub clearance_mm: f64,
}

/// Geometry of a candidate plated through-via checked against board and hard copper obstacles.
#[derive(Debug, Clone, Copy)]
pub struct ViaCheck<'a> {
    /// Net name carried by the candidate via.
    pub net: &'a str,
    /// Via center coordinate in millimeters.
    pub at: PointMm,
    /// Annular pad outer diameter in millimeters.
    pub size_mm: f64,
    /// Drill hole diameter in millimeters.
    pub drill_mm: f64,
    /// Copper-to-copper clearance requirement in millimeters.
    pub clearance_mm: f64,
}

/// Grid-node lookup key `(layer_idx, gx, gy, first_leg_dir)` for precomputed target doglegs.
type GoalEntryKey = (usize, usize, usize, u8);
/// Best dogleg length and polyline recorded per target entry key.
type GoalEntryMap = BTreeMap<GoalEntryKey, (f64, Vec<PointMm>)>;
/// Precomputed target doglegs grouped by grid cell `(layer_idx, gx, gy)`.
type GoalCellEntries = BTreeMap<(usize, usize, usize), Vec<(u8, f64, Vec<PointMm>)>>;
/// Deterministic A* open-set entry `(f_score, g_score, layer_idx, gx, gy, incoming_dir)`.
type OpenHeapNode = Reverse<(u64, u64, usize, usize, usize, u8)>;

/// Static board geometry and routing grid parameters shared across all 3 routing stages.
#[derive(Debug, Clone)]
pub struct BoardModel {
    /// Closed board Edge.Cuts polygon in millimeters.
    pub board_outline: Vec<PointMm>,
    /// Board bounding rectangle.
    pub board_bounds: RectMm,
    /// Minimum copper-to-edge clearance in millimeters.
    pub edge_clearance_mm: f64,
    /// Octilinear grid pitch in millimeters.
    pub grid_pitch_mm: f64,
    /// Grid column count along `+X`.
    pub cols: usize,
    /// Grid row count along `+Y`.
    pub rows: usize,
    /// All placed world pads across all components in deterministic `(refdes, pad_number)` order.
    pub pads: Vec<WorldPad>,
    /// All resolved keepout zones.
    pub keepouts: Vec<ResolvedKeepout>,
    /// Stage-1 locked copper pour zones (`In1.Cu` `GND` + `In2.Cu` power/ground zones).
    pub zones: Vec<CopperZone>,
}

impl BoardModel {
    /// Builds a [`BoardModel`] from a validated [`LayoutSpec`] and Stage 1 locked zones.
    #[must_use]
    pub fn from_spec(spec: &LayoutSpec, zones: Vec<CopperZone>) -> Self {
        let board_outline = spec.board.outline_polygon();
        let board_bounds = polygon_bounds(&board_outline)
            .unwrap_or_else(|| RectMm::new(0.0, 0.0, spec.board.width_mm, spec.board.height_mm));
        let pitch = spec.board.grid_pitch_mm;
        let cols = (((board_bounds.x_max - board_bounds.x_min) / pitch).floor() as usize)
            .saturating_add(1);
        let rows = (((board_bounds.y_max - board_bounds.y_min) / pitch).floor() as usize)
            .saturating_add(1);

        let mut pads = Vec::new();
        let mut sorted_comps: Vec<_> = spec.components.iter().collect();
        sorted_comps.sort_by(|a, b| a.refdes.cmp(&b.refdes));
        for comp in sorted_comps {
            let mut sorted_pads: Vec<_> = comp.pads.iter().collect();
            sorted_pads.sort_by(|a, b| a.number.cmp(&b.number));
            for pad in sorted_pads {
                let center = round_point_mm(comp.world_pad_center(pad));
                let polygon = comp.world_pad_polygon(pad);
                let bbox = polygon_bounds(&polygon)
                    .unwrap_or_else(|| RectMm::new(center.x, center.y, center.x, center.y));
                pads.push(WorldPad {
                    refdes: comp.refdes.clone(),
                    number: pad.number.clone(),
                    net: pad.net.clone(),
                    center,
                    polygon,
                    bbox,
                    kind: pad.kind,
                    drill_mm: pad.drill_mm,
                    comp_layer: comp.layer,
                    layers: pad.resolved_layers(),
                });
            }
        }

        let mut keepouts = Vec::new();
        for ko in &spec.keepouts {
            if let Some(polygon) = ko.resolved_polygon() {
                let bbox =
                    polygon_bounds(&polygon).unwrap_or_else(|| RectMm::new(0.0, 0.0, 0.0, 0.0));
                keepouts.push(ResolvedKeepout {
                    layers: ko.effective_layers(),
                    polygon,
                    bbox,
                    disallow_tracks: ko.disallow_tracks,
                    disallow_vias: ko.disallow_vias,
                });
            }
        }

        Self {
            board_outline,
            board_bounds,
            edge_clearance_mm: spec.board.edge_clearance_mm,
            grid_pitch_mm: pitch,
            cols,
            rows,
            pads,
            keepouts,
            zones,
        }
    }

    /// Converts integer grid cell `(gx, gy)` to its world millimeter coordinate.
    #[must_use]
    pub fn grid_to_world(&self, gx: usize, gy: usize) -> PointMm {
        round_point_mm(PointMm::new(
            self.board_bounds.x_min + (gx as f64) * self.grid_pitch_mm,
            self.board_bounds.y_min + (gy as f64) * self.grid_pitch_mm,
        ))
    }

    /// Returns the offset grid cell `(gx + dx, gy + dy)` if it lies within board grid bounds (`RULE-027`).
    #[must_use]
    pub fn offset_grid_cell(
        &self,
        gx: usize,
        gy: usize,
        dx: i32,
        dy: i32,
    ) -> Option<(usize, usize)> {
        let nx = gx.checked_add_signed(dx as isize)?;
        let ny = gy.checked_add_signed(dy as isize)?;
        if nx < self.cols && ny < self.rows {
            Some((nx, ny))
        } else {
            None
        }
    }

    /// Converts a world coordinate to the nearest clamped grid cell `(gx, gy)`.
    #[must_use]
    pub fn world_to_nearest_grid(&self, pt: PointMm) -> (usize, usize) {
        let gx = ((pt.x - self.board_bounds.x_min) / self.grid_pitch_mm).round() as isize;
        let gy = ((pt.y - self.board_bounds.y_min) / self.grid_pitch_mm).round() as isize;
        let cx = gx.clamp(0, self.cols.saturating_sub(1) as isize) as usize;
        let cy = gy.clamp(0, self.rows.saturating_sub(1) as isize) as usize;
        (cx, cy)
    }

    /// Returns the total number of cells in one 2D grid layer.
    #[must_use]
    pub const fn num_cells(&self) -> usize {
        self.cols * self.rows
    }

    /// Returns the flattened cell index `gy * cols + gx`.
    #[must_use]
    pub const fn cell_index(&self, gx: usize, gy: usize) -> usize {
        gy * self.cols + gx
    }

    /// Returns all world pads belonging to `net_name` in deterministic `(refdes, pad_number)` order.
    #[must_use]
    pub fn pads_for_net(&self, net_name: &str) -> Vec<&WorldPad> {
        self.pads
            .iter()
            .filter(|p| p.net.as_deref() == Some(net_name))
            .collect()
    }

    /// Verifies whether a candidate track segment clears all static obstacles, inner power zones, and `hard` copper.
    #[must_use]
    pub fn segment_clears_hard_obstacles(
        &self,
        seg: SegmentCheck<'_>,
        hard: HardObstacles<'_>,
    ) -> bool {
        let net = seg.net;
        let layer = seg.layer;
        let a = seg.start;
        let b = seg.end;
        let width_mm = seg.width_mm;
        let clearance_mm = seg.clearance_mm;
        if layer == CopperLayer::Inner1Cu {
            return false;
        }
        let half_w = width_mm * 0.5;
        let edge_req = self.edge_clearance_mm + half_w + CLEARANCE_SAFETY_EPS_MM;
        if !point_in_polygon(a, &self.board_outline)
            || !point_in_polygon(b, &self.board_outline)
            || segment_to_polygon_boundary_distance_mm(a, b, &self.board_outline) < edge_req
        {
            return false;
        }

        let seg_bbox = RectMm::new(a.x, a.y, b.x, b.y);

        let ko_req = half_w + CLEARANCE_SAFETY_EPS_MM;
        for keepout in &self.keepouts {
            if !keepout.disallow_tracks || !keepout.layers.contains(&layer) {
                continue;
            }
            if rects_strictly_overlap(expand_rect(seg_bbox, ko_req), keepout.bbox)
                && segment_to_polygon_distance_mm(a, b, &keepout.polygon) < ko_req
            {
                return false;
            }
        }

        // Reject routing non-zone signals through other-net copper pours on Inner2Cu.
        if layer == CopperLayer::Inner2Cu {
            for zone in &self.zones {
                if zone.layer != CopperLayer::Inner2Cu || zone.net == net {
                    continue;
                }
                let zone_req =
                    half_w + clearance_mm.max(zone.clearance_mm) + CLEARANCE_SAFETY_EPS_MM;
                if segment_to_polygon_distance_mm(a, b, &zone.polygon) < zone_req {
                    return false;
                }
            }
        }

        let pad_req = half_w + clearance_mm + CLEARANCE_SAFETY_EPS_MM;
        for pad in &self.pads {
            let same_net = pad.net.as_deref() == Some(net);
            if !same_net
                && pad.occupies_layer(layer)
                && rects_strictly_overlap(expand_rect(seg_bbox, pad_req), pad.bbox)
                && segment_to_polygon_distance_mm(a, b, &pad.polygon) < pad_req
            {
                return false;
            }
            if !same_net && let Some(drill) = pad.drill_mm {
                let hole_req = half_w
                    + drill * 0.5
                    + clearance_mm.max(KICAD_MIN_HOLE_CLEARANCE_MM)
                    + CLEARANCE_SAFETY_EPS_MM;
                if point_to_segment_distance_mm(pad.center, a, b) < hole_req {
                    return false;
                }
            }
        }

        for track in hard.tracks {
            if track.segment.layer != layer || track.segment.net == net {
                continue;
            }
            let req = half_w
                + track.segment.width_mm * 0.5
                + clearance_mm.max(track.clearance_mm)
                + CLEARANCE_SAFETY_EPS_MM;
            if rects_strictly_overlap(expand_rect(seg_bbox, req), track.bbox)
                && segment_to_segment_distance_mm(a, b, track.segment.start, track.segment.end)
                    < req
            {
                return false;
            }
        }

        for via in hard.vias {
            if via.via.net == net {
                continue;
            }
            let req = via_to_segment_required_distance_mm(
                via.via.size_mm,
                via.via.drill_mm,
                width_mm,
                clearance_mm.max(via.clearance_mm),
            );
            if point_to_segment_distance_mm(via.via.at, a, b) < req {
                return false;
            }
        }

        true
    }

    /// Verifies whether a candidate through-via clears board edges, keepouts, pads, drills, and `hard` copper.
    #[must_use]
    pub fn via_clears_hard_obstacles(&self, via: ViaCheck<'_>, hard: HardObstacles<'_>) -> bool {
        let net = via.net;
        let at = via.at;
        let size_mm = via.size_mm;
        let drill_mm = via.drill_mm;
        let clearance_mm = via.clearance_mm;
        let radius = size_mm * 0.5;
        let drill_r = drill_mm * 0.5;
        let edge_req = self.edge_clearance_mm + radius + CLEARANCE_SAFETY_EPS_MM;
        if !point_in_polygon(at, &self.board_outline)
            || point_to_polygon_boundary_distance_mm(at, &self.board_outline) < edge_req
        {
            return false;
        }

        let ko_req = radius + CLEARANCE_SAFETY_EPS_MM;
        for keepout in &self.keepouts {
            if !keepout.disallow_vias || keepout.layers.is_empty() {
                continue;
            }
            if point_to_polygon_distance_mm(at, &keepout.polygon) < ko_req {
                return false;
            }
        }

        let pad_req = radius + clearance_mm + CLEARANCE_SAFETY_EPS_MM;
        for pad in &self.pads {
            let same_net = pad.net.as_deref() == Some(net);
            if !same_net && point_to_polygon_distance_mm(at, &pad.polygon) < pad_req {
                return false;
            }
            // Hole-to-hole spacing applies to ALL drills, including same-net THT holes.
            if let Some(pad_drill) = pad.drill_mm {
                let hole_req =
                    drill_r + pad_drill * 0.5 + KICAD_MIN_HOLE_TO_HOLE_MM + CLEARANCE_SAFETY_EPS_MM;
                if at.distance_to(pad.center) < hole_req {
                    return false;
                }
            }
            // Avoid placing a via directly on a same-net SMD pad (requires capped/filled via-in-pad).
            if same_net
                && pad.kind == PadKind::Smd
                && point_to_polygon_distance_mm(at, &pad.polygon)
                    < radius + SAME_NET_SMD_VIA_STANDOFF_MM
            {
                return false;
            }
        }

        for track in hard.tracks {
            if track.segment.net == net {
                continue;
            }
            let req = via_to_segment_required_distance_mm(
                size_mm,
                drill_mm,
                track.segment.width_mm,
                clearance_mm.max(track.clearance_mm),
            );
            if point_to_segment_distance_mm(at, track.segment.start, track.segment.end) < req {
                return false;
            }
        }

        for existing_via in hard.vias {
            let req = via_to_via_required_distance_mm(
                size_mm,
                drill_mm,
                existing_via.via.size_mm,
                existing_via.via.drill_mm,
                existing_via.via.net == net,
                clearance_mm.max(existing_via.clearance_mm),
            );
            if at.distance_to(existing_via.via.at) < req {
                return false;
            }
        }

        true
    }

    /// Returns `true` if `pt` lies strictly inside a copper zone for `net` with `margin_mm` inward inset
    /// and is NOT subtracted by any higher-priority zone of a different net on the same layer.
    #[must_use]
    pub fn point_inside_net_zone(&self, net: &str, pt: PointMm, margin_mm: f64) -> bool {
        self.zones.iter().any(|zone| {
            if zone.net != net
                || !point_in_polygon(pt, &zone.polygon)
                || point_to_polygon_boundary_distance_mm(pt, &zone.polygon) < margin_mm
            {
                return false;
            }
            let shadowed_by_higher_priority = self.zones.iter().any(|other| {
                other.layer == zone.layer
                    && other.net != net
                    && other.priority >= zone.priority
                    && point_to_polygon_distance_mm(pt, &other.polygon)
                        < other.clearance_mm + margin_mm
            });
            !shadowed_by_higher_priority
        })
    }

    /// Returns `true` if `pt` lies inside or within `margin_mm` of any `In2.Cu` zone belonging to a different net.
    #[must_use]
    pub fn point_in_other_in2_zone(&self, net: &str, pt: PointMm, margin_mm: f64) -> bool {
        self.zones.iter().any(|zone| {
            zone.layer == CopperLayer::Inner2Cu
                && zone.net != net
                && point_to_polygon_distance_mm(pt, &zone.polygon) < margin_mm
        })
    }

    /// Returns `true` if at least one copper layer carries a single connected plane covering all zones of `net` on that layer.
    #[must_use]
    pub fn net_zones_connected(&self, net: &str) -> bool {
        let mut by_layer: BTreeMap<CopperLayer, Vec<&Vec<PointMm>>> = BTreeMap::new();
        for zone in &self.zones {
            if zone.net == net {
                by_layer.entry(zone.layer).or_default().push(&zone.polygon);
            }
        }
        if by_layer.is_empty() {
            return false;
        }
        by_layer.values().all(|polys| {
            if polys.len() <= 1 {
                return true;
            }
            let mut visited = vec![false; polys.len()];
            let mut stack = vec![0_usize];
            visited[0] = true;
            while let Some(u) = stack.pop() {
                for v in 0..polys.len() {
                    if !visited[v] && polygons_overlap(polys[u], polys[v]) {
                        visited[v] = true;
                        stack.push(v);
                    }
                }
            }
            visited.into_iter().all(|v| v)
        })
    }
}

/// Computes the required center-to-segment clearance between a through-via and an other-net track (`RULE-027`).
#[must_use]
pub fn via_to_segment_required_distance_mm(
    via_size_mm: f64,
    via_drill_mm: f64,
    track_width_mm: f64,
    clearance_mm: f64,
) -> f64 {
    let half_w = track_width_mm * 0.5;
    let pad_req = via_size_mm * 0.5 + half_w + clearance_mm + CLEARANCE_SAFETY_EPS_MM;
    let hole_req = via_drill_mm * 0.5
        + half_w
        + clearance_mm.max(KICAD_MIN_HOLE_CLEARANCE_MM)
        + CLEARANCE_SAFETY_EPS_MM;
    pad_req.max(hole_req)
}

/// Computes the required center-to-center distance between two through-vias (`RULE-027`).
#[must_use]
pub fn via_to_via_required_distance_mm(
    size_a_mm: f64,
    drill_a_mm: f64,
    size_b_mm: f64,
    drill_b_mm: f64,
    same_net: bool,
    clearance_mm: f64,
) -> f64 {
    let hole_req =
        drill_a_mm * 0.5 + drill_b_mm * 0.5 + KICAD_MIN_HOLE_TO_HOLE_MM + CLEARANCE_SAFETY_EPS_MM;
    if same_net {
        hole_req
    } else {
        let copper_req = size_a_mm * 0.5 + size_b_mm * 0.5 + clearance_mm + CLEARANCE_SAFETY_EPS_MM;
        copper_req.max(hole_req)
    }
}

/// Soft negotiated-congestion cost surface used by Stage 3 PathFinder.
#[derive(Debug, Clone)]
pub struct CongestionField<'a> {
    /// Allowed routing layer order matching the slice index of `present_count` / `history_cost`.
    pub layers: &'a [CopperLayer],
    /// Number of other Stage 3 nets occupying each `(layer_idx, cell)`.
    pub present_count: &'a [u16],
    /// Accumulated PathFinder historical congestion penalty per `(layer_idx, cell)`.
    pub history_cost: &'a [f64],
    /// Multiplicative weight on `present_count` for the current iteration.
    pub present_factor: f64,
    /// Total cells per layer (`cols * rows`).
    pub num_cells: usize,
}

impl CongestionField<'_> {
    /// Returns the additive congestion penalty in millimeters for entering `(layer_idx, cell)`.
    #[must_use]
    pub fn cell_penalty_mm(&self, layer_idx: usize, cell: usize, pitch_mm: f64) -> f64 {
        let flat = layer_idx * self.num_cells + cell;
        let present = f64::from(self.present_count.get(flat).copied().unwrap_or(0));
        let history = self.history_cost.get(flat).copied().unwrap_or(0.0);
        self.present_factor * present * pitch_mm + history
    }
}

/// Parameters governing a single octilinear A* search between two endpoints.
#[derive(Debug, Clone)]
pub struct AStarRequest<'a> {
    /// Net name being routed.
    pub net: &'a str,
    /// Trace width in millimeters.
    pub width_mm: f64,
    /// Clearance requirement in millimeters.
    pub clearance_mm: f64,
    /// Via outer diameter in millimeters.
    pub via_size_mm: f64,
    /// Via drill diameter in millimeters.
    pub via_drill_mm: f64,
    /// Copper layers permitted for this search (must never include `In1.Cu`).
    pub allowed_layers: &'a [CopperLayer],
    /// Start world point (typically a pad center).
    pub start: PointMm,
    /// Copper layers on which `start` may legally begin.
    pub start_layers: &'a [CopperLayer],
    /// Optional forced start heading (used by coupled diff-pair trunk search).
    pub start_forced_dir: Option<u8>,
    /// Target world point (typically a pad center).
    pub goal: PointMm,
    /// Copper layers on which `goal` may legally terminate.
    pub goal_layers: &'a [CopperLayer],
    /// Optional forced arrival heading at `goal`.
    pub goal_forced_dir: Option<u8>,
    /// Optional existing same-net segment neighbor points incident to `start` per layer.
    pub start_incident_neighbors: BTreeMap<CopperLayer, Vec<PointMm>>,
    /// Optional existing same-net segment neighbor points incident to `goal` per layer.
    pub goal_incident_neighbors: BTreeMap<CopperLayer, Vec<PointMm>>,
    /// Existing same-net segments on the board to avoid crossing/overlapping or forming unchamfered T-junctions.
    pub same_net_tracks: &'a [TrackSegment],
}

/// Output of a successful octilinear A* search between two endpoints.
#[derive(Debug, Clone)]
pub struct AStarPath {
    /// Routed copper track segments (collinearly simplified per layer).
    pub segments: Vec<TrackSegment>,
    /// Vias placed during layer transitions.
    pub vias: Vec<ViaDef>,
}

/// Returns `true` if a new segment leaving `anchor` toward `next_pt` forms `>= 135 deg` with all existing neighbors.
fn respects_incident_angles(anchor: PointMm, next_pt: PointMm, existing: &[PointMm]) -> bool {
    existing.iter().all(|&other| {
        interior_angle_deg(anchor, other, next_pt)
            .is_some_and(|ang| ang >= MIN_VALID_BEND_ANGLE_DEG)
    })
}

/// Returns `true` if segment `a..b` on `layer` avoids creating illegal T-junctions or sharp crossings with `same_net_tracks`.
#[must_use]
pub fn clears_same_net_segments(
    a: PointMm,
    b: PointMm,
    layer: CopperLayer,
    same_net_tracks: &[TrackSegment],
    allowed_endpoints: &[PointMm],
) -> bool {
    for existing in same_net_tracks {
        if existing.layer != layer {
            continue;
        }
        if (a.approx_eq(existing.start, COINCIDENT_EPS_MM)
            && b.approx_eq(existing.end, COINCIDENT_EPS_MM))
            || (a.approx_eq(existing.end, COINCIDENT_EPS_MM)
                && b.approx_eq(existing.start, COINCIDENT_EPS_MM))
        {
            return false;
        }
        let mut shared_anchor = false;
        for (va, other_a, vb, other_b) in [
            (a, b, existing.start, existing.end),
            (a, b, existing.end, existing.start),
            (b, a, existing.start, existing.end),
            (b, a, existing.end, existing.start),
        ] {
            if va.approx_eq(vb, COINCIDENT_EPS_MM) {
                if !allowed_endpoints
                    .iter()
                    .any(|&ep| ep.approx_eq(va, COINCIDENT_EPS_MM))
                {
                    return false;
                }
                if !interior_angle_deg(va, other_a, other_b)
                    .is_some_and(|ang| ang >= MIN_VALID_BEND_ANGLE_DEG)
                {
                    return false;
                }
                shared_anchor = true;
            }
        }
        if shared_anchor {
            continue;
        }
        if segment_to_segment_distance_mm(a, b, existing.start, existing.end)
            <= SAME_NET_SEPARATION_TOL_MM
        {
            return false;
        }
    }
    true
}

/// Computes the admissible octile distance heuristic in millimeters between two points.
#[must_use]
fn octile_distance_mm(a: PointMm, b: PointMm) -> f64 {
    let dx = (a.x - b.x).abs();
    let dy = (a.y - b.y).abs();
    let lo = dx.min(dy);
    let hi = dx.max(dy);
    lo * std::f64::consts::SQRT_2 + (hi - lo)
}

/// Converts a non-negative millimeter cost into a fixed-point `u64` key for deterministic heap ordering.
#[must_use]
fn to_cost_units(cost_mm: f64) -> u64 {
    if !cost_mm.is_finite() || cost_mm <= 0.0 {
        0
    } else {
        (cost_mm * COST_SCALE).round() as u64
    }
}

/// Checks whether a candidate via at `(gx, gy)` is stacked on an immediate parent via or violates intra-path hole-to-hole spacing.
fn via_clears_ancestor_chain(
    board: &BoardModel,
    parent: &[Option<usize>],
    sid: usize,
    curr_pt: PointMm,
    num_cells: usize,
    min_same_net_via_sep: f64,
) -> bool {
    let decode = |state: usize| -> (usize, usize, usize) {
        let rem = state / 8;
        let lidx = rem / num_cells;
        let cell = rem % num_cells;
        (lidx, cell % board.cols, cell / board.cols)
    };
    let (mut cur_lidx, mut cur_gx, mut cur_gy) = decode(sid);
    let mut cursor = parent[sid];
    let mut first_step = true;
    while let Some(prev_sid) = cursor {
        let (prev_lidx, prev_gx, prev_gy) = decode(prev_sid);
        if prev_lidx != cur_lidx {
            // Immediately forbid consecutive stacked vias at the same cell.
            if first_step && prev_gx == cur_gx && prev_gy == cur_gy {
                return false;
            }
            let via_pt = board.grid_to_world(cur_gx, cur_gy);
            if curr_pt.distance_to(via_pt) < min_same_net_via_sep {
                return false;
            }
        }
        cur_lidx = prev_lidx;
        cur_gx = prev_gx;
        cur_gy = prev_gy;
        first_step = false;
        cursor = parent[prev_sid];
    }
    true
}

/// Runs deterministic zero-`90 deg`-bend octilinear A* routing from `req.start` to `req.goal`.
#[must_use]
pub fn octilinear_astar(
    board: &BoardModel,
    req: &AStarRequest<'_>,
    hard_tracks: &[CommittedTrack],
    hard_vias: &[CommittedVia],
    congestion: Option<&CongestionField<'_>>,
) -> Option<AStarPath> {
    let num_layers = req.allowed_layers.len();
    if num_layers == 0 {
        return None;
    }

    let hard = HardObstacles {
        tracks: hard_tracks,
        vias: hard_vias,
    };
    let allowed_anchors = [req.start, req.goal];
    let dogleg_clears = |layer: CopperLayer, leg: &[PointMm]| -> bool {
        leg.windows(2).all(|w| {
            board.segment_clears_hard_obstacles(
                SegmentCheck {
                    net: req.net,
                    layer,
                    start: w[0],
                    end: w[1],
                    width_mm: req.width_mm,
                    clearance_mm: req.clearance_mm,
                },
                hard,
            ) && clears_same_net_segments(w[0], w[1], layer, req.same_net_tracks, &allowed_anchors)
        })
    };

    // Fast direct-dogleg path when unconstrained by forced headings or Stage 3 congestion.
    if req.start_forced_dir.is_none() && req.goal_forced_dir.is_none() && congestion.is_none() {
        for &layer in req.allowed_layers {
            if !req.start_layers.contains(&layer) || !req.goal_layers.contains(&layer) {
                continue;
            }
            for leg in octilinear_doglegs(req.start, req.goal) {
                if leg.len() < 2 {
                    continue;
                }
                let start_ok = req
                    .start_incident_neighbors
                    .get(&layer)
                    .is_none_or(|n| respects_incident_angles(req.start, leg[1], n));
                let goal_ok = req
                    .goal_incident_neighbors
                    .get(&layer)
                    .is_none_or(|n| respects_incident_angles(req.goal, leg[leg.len() - 2], n));
                if start_ok && goal_ok && dogleg_clears(layer, &leg) {
                    let simplified = simplify_collinear_polyline(&leg);
                    let segments = polyline_to_segments(&simplified, req.width_mm, layer, req.net);
                    if !segments.is_empty() {
                        return Some(AStarPath {
                            segments,
                            vias: Vec::new(),
                        });
                    }
                }
            }
        }
    }

    let num_cells = board.cols.checked_mul(board.rows)?;
    let total_states = num_layers.checked_mul(num_cells)?.checked_mul(8)?;
    let state_id = |layer_idx: usize, gx: usize, gy: usize, dir: u8| -> usize {
        ((layer_idx * num_cells) + board.cell_index(gx, gy)) * 8 + usize::from(dir)
    };

    let mut goal_entries: GoalEntryMap = BTreeMap::new();
    let (goal_cx, goal_cy) = board.world_to_nearest_grid(req.goal);
    let goal_radius = if req.goal_forced_dir.is_some() {
        FORCED_DIR_GRID_RADIUS
    } else {
        PAD_ENTRY_GRID_RADIUS
    };
    for (layer_idx, &layer) in req.allowed_layers.iter().enumerate() {
        if !req.goal_layers.contains(&layer) {
            continue;
        }
        for dy in -goal_radius..=goal_radius {
            for dx in -goal_radius..=goal_radius {
                let Some((gx, gy)) = board.offset_grid_cell(goal_cx, goal_cy, dx, dy) else {
                    continue;
                };
                let grid_pt = board.grid_to_world(gx, gy);

                if grid_pt.approx_eq(req.goal, COINCIDENT_EPS_MM) {
                    if let Some(forced) = req.goal_forced_dir {
                        goal_entries
                            .entry((layer_idx, gx, gy, forced))
                            .or_insert_with(|| (0.0, vec![req.goal]));
                    } else {
                        for d in 0..8_u8 {
                            goal_entries
                                .entry((layer_idx, gx, gy, d))
                                .or_insert_with(|| (0.0, vec![req.goal]));
                        }
                    }
                    continue;
                }

                for leg in octilinear_doglegs(grid_pt, req.goal) {
                    if leg.len() < 2 {
                        continue;
                    }
                    let Some(first_dir) = octilinear_dir(leg[0], leg[1]) else {
                        continue;
                    };
                    if let Some(forced) = req.goal_forced_dir
                        && octilinear_dir(leg[leg.len() - 2], leg[leg.len() - 1]) != Some(forced)
                    {
                        continue;
                    }
                    if let Some(existing) = req.goal_incident_neighbors.get(&layer)
                        && !respects_incident_angles(req.goal, leg[leg.len() - 2], existing)
                    {
                        continue;
                    }
                    if !dogleg_clears(layer, &leg) {
                        continue;
                    }
                    let leg_len = polyline_length_mm(&leg);
                    let entry = goal_entries
                        .entry((layer_idx, gx, gy, first_dir))
                        .or_insert_with(|| (f64::INFINITY, Vec::new()));
                    if leg_len < entry.0 {
                        *entry = (leg_len, leg);
                    }
                }
            }
        }
    }

    if goal_entries.is_empty() {
        return None;
    }

    let mut goal_cells: GoalCellEntries = BTreeMap::new();
    for ((layer_idx, gx, gy, first_dir), (cost, leg)) in goal_entries {
        goal_cells
            .entry((layer_idx, gx, gy))
            .or_default()
            .push((first_dir, cost, leg));
    }

    let mut g_cost = vec![u64::MAX; total_states];
    let mut parent: Vec<Option<usize>> = vec![None; total_states];
    let mut start_doglegs: BTreeMap<usize, Vec<PointMm>> = BTreeMap::new();
    let mut forced_on_grid_starts: BTreeSet<usize> = BTreeSet::new();
    let mut open: BinaryHeap<OpenHeapNode> = BinaryHeap::new();

    let (start_cx, start_cy) = board.world_to_nearest_grid(req.start);
    let start_radius = if req.start_forced_dir.is_some() {
        FORCED_DIR_GRID_RADIUS
    } else {
        PAD_ENTRY_GRID_RADIUS
    };
    for (layer_idx, &layer) in req.allowed_layers.iter().enumerate() {
        if !req.start_layers.contains(&layer) {
            continue;
        }
        for dy in -start_radius..=start_radius {
            for dx in -start_radius..=start_radius {
                let Some((gx, gy)) = board.offset_grid_cell(start_cx, start_cy, dx, dy) else {
                    continue;
                };
                let grid_pt = board.grid_to_world(gx, gy);

                if grid_pt.approx_eq(req.start, COINCIDENT_EPS_MM) {
                    let dirs: Vec<u8> = match req.start_forced_dir {
                        Some(d) => vec![d],
                        None => (0..8_u8).collect(),
                    };
                    for dir in dirs {
                        let (ddx, ddy) = DIR8_DELTA[usize::from(dir)];
                        let probe = PointMm::new(
                            req.start.x + (ddx as f64) * board.grid_pitch_mm,
                            req.start.y + (ddy as f64) * board.grid_pitch_mm,
                        );
                        if let Some(existing) = req.start_incident_neighbors.get(&layer)
                            && !respects_incident_angles(req.start, probe, existing)
                        {
                            continue;
                        }
                        let sid = state_id(layer_idx, gx, gy, dir);
                        let h = to_cost_units(octile_distance_mm(grid_pt, req.goal));
                        if 0 < g_cost[sid] {
                            g_cost[sid] = 0;
                            start_doglegs.insert(sid, vec![req.start]);
                            if req.start_forced_dir.is_some() {
                                forced_on_grid_starts.insert(sid);
                            }
                            open.push(Reverse((h, 0, layer_idx, gx, gy, dir)));
                        }
                    }
                    continue;
                }

                for leg in octilinear_doglegs(req.start, grid_pt) {
                    if leg.len() < 2 {
                        continue;
                    }
                    let Some(arrive_dir) = octilinear_dir(leg[leg.len() - 2], leg[leg.len() - 1])
                    else {
                        continue;
                    };
                    if let Some(forced) = req.start_forced_dir
                        && octilinear_dir(leg[0], leg[1]) != Some(forced)
                    {
                        continue;
                    }
                    if let Some(existing) = req.start_incident_neighbors.get(&layer)
                        && !respects_incident_angles(req.start, leg[1], existing)
                    {
                        continue;
                    }
                    if !dogleg_clears(layer, &leg) {
                        continue;
                    }
                    let g = to_cost_units(polyline_length_mm(&leg));
                    let sid = state_id(layer_idx, gx, gy, arrive_dir);
                    if g < g_cost[sid] {
                        g_cost[sid] = g;
                        start_doglegs.insert(sid, leg);
                        let h = to_cost_units(octile_distance_mm(grid_pt, req.goal));
                        // saturating_add - A* f-score saturates at u64::MAX rather than wrapping.
                        open.push(Reverse((
                            g.saturating_add(h),
                            g,
                            layer_idx,
                            gx,
                            gy,
                            arrive_dir,
                        )));
                    }
                }
            }
        }
    }

    let min_same_net_via_sep =
        req.via_drill_mm + KICAD_MIN_HOLE_TO_HOLE_MM + CLEARANCE_SAFETY_EPS_MM;
    let mut expansions = 0_usize;
    let mut best_goal: Option<(u64, usize, Vec<PointMm>)> = None;

    while let Some(Reverse((f_curr, g_curr, layer_idx, gx, gy, dir))) = open.pop() {
        if let Some((best_total, _, _)) = &best_goal
            && f_curr >= *best_total
        {
            break;
        }
        let sid = state_id(layer_idx, gx, gy, dir);
        if g_curr > g_cost[sid] {
            continue;
        }
        expansions += 1;
        if expansions > MAX_ASTAR_EXPANSIONS {
            break;
        }

        let curr_pt = board.grid_to_world(gx, gy);
        let curr_layer = req.allowed_layers[layer_idx];

        if let Some(candidates) = goal_cells.get(&(layer_idx, gx, gy)) {
            for (first_leg_dir, leg_cost_mm, leg) in candidates {
                let valid_turn = if leg.len() <= 1 {
                    req.goal_forced_dir.is_none_or(|f| f == dir)
                } else {
                    dir8_turn_steps(dir, *first_leg_dir) <= 1
                };
                if !valid_turn {
                    continue;
                }
                let turn_pen = if leg.len() > 1 && *first_leg_dir != dir {
                    TURN_45_PENALTY_PITCHES * board.grid_pitch_mm
                } else {
                    0.0
                };
                // saturating_add - cost accumulation saturates safely at u64::MAX.
                let total = g_curr.saturating_add(to_cost_units(*leg_cost_mm + turn_pen));
                let better = best_goal.as_ref().is_none_or(|(b, _, _)| total < *b);
                if better {
                    best_goal = Some((total, sid, leg.clone()));
                }
            }
        }

        // Same-layer octilinear neighbors: ONLY 0 deg or +-45 deg turns (strict zero 90-deg invariant!).
        // When departing directly from an on-grid `start_forced_dir`, the very first hop must hold `dir`.
        let next_dirs_buf: &[u8] = if forced_on_grid_starts.contains(&sid) {
            &[dir]
        } else {
            &[dir, (dir + 1) % 8, (dir + 7) % 8]
        };
        for &ndir in next_dirs_buf {
            let (ddx, ddy) = DIR8_DELTA[usize::from(ndir)];
            let Some((nx, ny)) = board.offset_grid_cell(gx, gy, ddx, ddy) else {
                continue;
            };
            let next_pt = board.grid_to_world(nx, ny);

            let mut step_mm = dir8_step_multiplier(ndir) * board.grid_pitch_mm;
            if ndir != dir {
                step_mm += TURN_45_PENALTY_PITCHES * board.grid_pitch_mm;
            }
            if let Some(cf) = congestion
                && let Some(cf_lidx) = cf.layers.iter().position(|&l| l == curr_layer)
            {
                step_mm +=
                    cf.cell_penalty_mm(cf_lidx, board.cell_index(nx, ny), board.grid_pitch_mm);
            }
            // saturating_add - A* g-score saturates cleanly at u64::MAX.
            let ng = g_curr.saturating_add(to_cost_units(step_mm));
            let nsid = state_id(layer_idx, nx, ny, ndir);
            if ng >= g_cost[nsid] {
                continue;
            }

            if !board.segment_clears_hard_obstacles(
                SegmentCheck {
                    net: req.net,
                    layer: curr_layer,
                    start: curr_pt,
                    end: next_pt,
                    width_mm: req.width_mm,
                    clearance_mm: req.clearance_mm,
                },
                hard,
            ) || !clears_same_net_segments(
                curr_pt,
                next_pt,
                curr_layer,
                req.same_net_tracks,
                &allowed_anchors,
            ) {
                continue;
            }

            g_cost[nsid] = ng;
            parent[nsid] = Some(sid);
            let h = to_cost_units(octile_distance_mm(next_pt, req.goal));
            // saturating_add - A* f-score saturates cleanly at u64::MAX.
            open.push(Reverse((ng.saturating_add(h), ng, layer_idx, nx, ny, ndir)));
        }

        if num_layers > 1
            && board.via_clears_hard_obstacles(
                ViaCheck {
                    net: req.net,
                    at: curr_pt,
                    size_mm: req.via_size_mm,
                    drill_mm: req.via_drill_mm,
                    clearance_mm: req.clearance_mm,
                },
                hard,
            )
            && via_clears_ancestor_chain(
                board,
                &parent,
                sid,
                curr_pt,
                num_cells,
                min_same_net_via_sep,
            )
        {
            let mut via_step_mm = VIA_PENALTY_PITCHES * board.grid_pitch_mm;
            if let Some(cf) = congestion {
                for (cf_lidx, _) in cf.layers.iter().enumerate() {
                    via_step_mm += 0.5
                        * cf.cell_penalty_mm(
                            cf_lidx,
                            board.cell_index(gx, gy),
                            board.grid_pitch_mm,
                        );
                }
            }
            // saturating_add - A* via transition cost saturates cleanly at u64::MAX.
            let ng = g_curr.saturating_add(to_cost_units(via_step_mm));
            for (next_lidx, &next_layer) in req.allowed_layers.iter().enumerate() {
                if next_lidx == layer_idx {
                    continue;
                }
                if next_layer == CopperLayer::Inner2Cu
                    && board.point_in_other_in2_zone(
                        req.net,
                        curr_pt,
                        req.via_size_mm * 0.5 + req.clearance_mm + CLEARANCE_SAFETY_EPS_MM,
                    )
                {
                    continue;
                }
                for ndir in 0..8_u8 {
                    let nsid = state_id(next_lidx, gx, gy, ndir);
                    if ng < g_cost[nsid] {
                        g_cost[nsid] = ng;
                        parent[nsid] = Some(sid);
                        let h = to_cost_units(octile_distance_mm(curr_pt, req.goal));
                        // saturating_add - A* f-score saturates cleanly at u64::MAX.
                        open.push(Reverse((ng.saturating_add(h), ng, next_lidx, gx, gy, ndir)));
                    }
                }
            }
        }
    }

    let (_, final_sid, goal_leg) = best_goal?;

    let mut chain = Vec::new();
    let mut cursor = final_sid;
    loop {
        chain.push(cursor);
        if let Some(prev) = parent[cursor] {
            cursor = prev;
        } else {
            break;
        }
    }
    chain.reverse();

    let decode = |sid: usize| -> (usize, usize, usize) {
        let rem = sid / 8;
        let lidx = rem / num_cells;
        let cell = rem % num_cells;
        let gy = cell / board.cols;
        let gx = cell % board.cols;
        (lidx, gx, gy)
    };

    let mut segments = Vec::new();
    let mut vias = Vec::new();
    let mut current_poly: Vec<PointMm> = Vec::new();
    let first_sid = *chain.first()?;
    let (mut active_lidx, first_gx, first_gy) = decode(first_sid);

    if let Some(start_leg) = start_doglegs.get(&first_sid) {
        current_poly.extend_from_slice(start_leg);
    } else {
        current_poly.push(board.grid_to_world(first_gx, first_gy));
    }

    for &sid in &chain[1..] {
        let (lidx, gx, gy) = decode(sid);
        let pt = board.grid_to_world(gx, gy);
        if lidx != active_lidx {
            let simplified = simplify_collinear_polyline(&current_poly);
            segments.extend(polyline_to_segments(
                &simplified,
                req.width_mm,
                req.allowed_layers[active_lidx],
                req.net,
            ));
            vias.push(ViaDef {
                at: pt,
                size_mm: req.via_size_mm,
                drill_mm: req.via_drill_mm,
                layers: (CopperLayer::FrontCu, CopperLayer::BackCu),
                net: req.net.to_owned(),
            });
            current_poly.clear();
            current_poly.push(pt);
            active_lidx = lidx;
        } else {
            current_poly.push(pt);
        }
    }

    if goal_leg.len() > 1 {
        current_poly.extend_from_slice(&goal_leg[1..]);
    } else if let Some(&last) = goal_leg.first() {
        current_poly.push(last);
    }

    let simplified = simplify_collinear_polyline(&current_poly);
    segments.extend(polyline_to_segments(
        &simplified,
        req.width_mm,
        req.allowed_layers[active_lidx],
        req.net,
    ));

    Some(AStarPath { segments, vias })
}

/// Converts a simplified polyline into non-degenerate [`TrackSegment`]s.
#[must_use]
pub fn polyline_to_segments(
    points: &[PointMm],
    width_mm: f64,
    layer: CopperLayer,
    net: &str,
) -> Vec<TrackSegment> {
    let mut out = Vec::new();
    for win in points.windows(2) {
        if win[0].distance_to(win[1]) > COINCIDENT_EPS_MM {
            out.push(TrackSegment {
                start: round_point_mm(win[0]),
                end: round_point_mm(win[1]),
                width_mm,
                layer,
                net: net.to_owned(),
            });
        }
    }
    out
}

/// Returns every grid cell `(layer_idx, cell)` within clearance halo of `segments` and `vias` for PathFinder occupancy.
#[must_use]
pub fn collect_occupied_cells(
    board: &BoardModel,
    layers: &[CopperLayer],
    segments: &[TrackSegment],
    vias: &[ViaDef],
    clearance_mm: f64,
) -> BTreeSet<(usize, usize)> {
    let mut cells = BTreeSet::new();
    for seg in segments {
        let Some(lidx) = layers.iter().position(|&l| l == seg.layer) else {
            continue;
        };
        let halo = seg.width_mm * 0.5 + clearance_mm + board.grid_pitch_mm * 0.5;
        let min_x = seg.start.x.min(seg.end.x) - halo;
        let max_x = seg.start.x.max(seg.end.x) + halo;
        let min_y = seg.start.y.min(seg.end.y) - halo;
        let max_y = seg.start.y.max(seg.end.y) + halo;
        let (gx0, gy0) = board.world_to_nearest_grid(PointMm::new(min_x, min_y));
        let (gx1, gy1) = board.world_to_nearest_grid(PointMm::new(max_x, max_y));
        for gy in gy0..=gy1 {
            for gx in gx0..=gx1 {
                let pt = board.grid_to_world(gx, gy);
                if point_to_segment_distance_mm(pt, seg.start, seg.end) <= halo {
                    cells.insert((lidx, board.cell_index(gx, gy)));
                }
            }
        }
    }
    for via in vias {
        let halo = via.size_mm * 0.5 + clearance_mm + board.grid_pitch_mm * 0.5;
        let (gx0, gy0) =
            board.world_to_nearest_grid(PointMm::new(via.at.x - halo, via.at.y - halo));
        let (gx1, gy1) =
            board.world_to_nearest_grid(PointMm::new(via.at.x + halo, via.at.y + halo));
        for (lidx, _) in layers.iter().enumerate() {
            for gy in gy0..=gy1 {
                for gx in gx0..=gx1 {
                    let pt = board.grid_to_world(gx, gy);
                    if pt.distance_to(via.at) <= halo {
                        cells.insert((lidx, board.cell_index(gx, gy)));
                    }
                }
            }
        }
    }
    cells
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::geom::polyline_min_angle_deg;

    #[test]
    fn octilinear_doglegs_enforce_135_degree_bends_on_off_grid_pads() {
        let from = PointMm::new(40.73, 13.4);
        let to = PointMm::new(40.50, 13.25);
        let legs = octilinear_doglegs(from, to);
        assert_eq!(legs.len(), 2);
        for leg in legs {
            assert_eq!(leg.len(), 3);
            let min_ang = polyline_min_angle_deg(&leg);
            assert!(
                min_ang.is_some_and(|a| (a - 135.0).abs() <= 1e-2),
                "expected 135 deg bend, got {min_ang:?} for {leg:?}"
            );
        }
    }
}

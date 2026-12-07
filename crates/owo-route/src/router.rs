//! Pure-Rust 3-stage octilinear A* + PathFinder rip-up PCB router (`AGENTS.md` Rules 1–4).

use std::collections::{BTreeMap, BTreeSet};

use owo_cad_core::ir::{CopperLayer, CopperZone, DesignIr, PadKind, TrackSegment, ViaDef};
use owo_cad_core::linter::{LintConfig, LintReport, LintSeverity, lint_design};
use owo_cad_core::units::{
    PointMm, RectMm, interior_angle_deg, point_in_polygon, point_to_segment_distance_mm,
    polygons_overlap,
};

use crate::design_builder::build_design_ir;
use crate::diff_pair::{
    DIFF_PAIR_GAP_TOL_MM, lengthen_polyline_with_45deg_trombone, route_diff_pair,
    segments_to_polyline,
};
use crate::error::{RouteError, RouteResult};
use crate::geom::{
    COINCIDENT_EPS_MM, COLLINEAR_MERGE_TOL_DEG, COORD_ROUND_SCALE, MIN_CLIPPED_ZONE_DIM_MM,
    MIN_VALID_BEND_ANGLE_DEG, clip_zone_rect_against_keepouts, intersect_rects_checked,
    point_to_polygon_boundary_distance_mm, polygon_bounds, polyline_length_mm, round_metric_6,
    round_point_mm, segment_to_segment_distance_mm,
};
use crate::lockfile::{
    LOCKFILE_SCHEMA_VERSION, LayoutLockfile, LockedNetRoute, LockedPadAnchor, LockedPlacement,
    RoutingMetrics,
};
use crate::obstacles::{
    AStarRequest, BoardModel, CLEARANCE_SAFETY_EPS_MM, CommittedTrack, CommittedVia,
    CongestionField, HardObstacles, SegmentCheck, ViaCheck, clears_same_net_segments,
    collect_occupied_cells, octilinear_astar, octilinear_doglegs, polyline_to_segments,
    via_to_segment_required_distance_mm, via_to_via_required_distance_mm,
};
use crate::sha256::sha256_hex;
use crate::spec::{
    DEFAULT_VIA_SIZE_MM, DEFAULT_ZONE_CLEARANCE_MM, DEFAULT_ZONE_MIN_THICKNESS_MM, DiffPairSpec,
    LayoutSpec, NetClassSpec, PCBWAY_MIN_CLEARANCE_MM, PCBWAY_MIN_DRILL_MM,
    PCBWAY_MIN_TRACK_WIDTH_MM, RoutingStage,
};

/// Margin in millimeters between clipped copper zone polygons and keepout boundaries.
const ZONE_KEEPOUT_MARGIN_MM: f64 = 0.25;
/// Extra safety inset in millimeters added to `edge_clearance_mm` for generated inner plane zones.
const ZONE_EDGE_EXTRA_INSET_MM: f64 = 0.20;
/// Corner-radius diagonal inset factor `1 - 1/sqrt(2)` (rounded up to `0.30`) for rectangular planes in rounded boards.
const ROUNDED_CORNER_INSET_FACTOR: f64 = 0.30;
/// Extra inward margin in millimeters beyond via radius required when dropping a Stage 1 plane via inside a zone.
const STAGE1_ZONE_VIA_MARGIN_EXTRA_MM: f64 = 0.15;
/// Inward zone margin in millimeters required for a through-hole pad to count as directly connected to an inner plane.
const STAGE1_THT_ZONE_MARGIN_MM: f64 = 0.25;
/// Minimum offset in millimeters from an SMD pad center to a Stage 1 return/power via site.
const STAGE1_VIA_MIN_OFFSET_MM: f64 = 0.60;
/// Maximum search radius in millimeters when placing a Stage 1 return/power via beside an SMD pad.
const STAGE1_VIA_SEARCH_MAX_MM: f64 = 5.0;
/// Base PathFinder present-congestion multiplier on iteration 1.
const PATHFINDER_BASE_PRESENT_FACTOR: f64 = 0.65;
/// Per-iteration PathFinder present-congestion escalation factor.
const PATHFINDER_PRESENT_GROWTH: f64 = 1.40;
/// Per-conflict PathFinder historical penalty increment in grid pitches.
const PATHFINDER_HISTORY_STEP_PITCHES: f64 = 2.50;
/// Default Stage 1 fallback trace width in millimeters when no explicit net class is declared for ground.
const DEFAULT_POWER_WIDTH_MM: f64 = 0.25;
/// Default Stage 1 fallback clearance in millimeters when no explicit net class is declared for ground.
const DEFAULT_POWER_CLEARANCE_MM: f64 = 0.15;

/// Complete output of a deterministic 3-stage routing run.
#[derive(Debug, Clone)]
pub struct RouteOutput {
    /// Deterministic `layout.lock.json` model.
    pub lockfile: LayoutLockfile,
    /// Complete 4-layer KiCad 10 `DesignIr` ready for emission and DRC.
    pub design: DesignIr,
    /// Declared net classes carried forward into `.kicad_pro` `net_settings`.
    pub net_classes: Vec<NetClassSpec>,
    /// OwO 7-Rule lint report verifying `0` errors on the routed board.
    pub lint_report: LintReport,
    /// Net names whose Stage 1 or Stage 2 routes were replayed verbatim from an input lockfile.
    pub replayed_stage12_nets: BTreeSet<String>,
}

/// Resolved per-net routing parameters derived from `nets` and `net_classes`.
#[derive(Debug, Clone)]
struct NetParams {
    /// Net name.
    name: String,
    /// Effective routing stage (`1`, `2`, or `3`).
    stage: RoutingStage,
    /// Trace width in millimeters.
    width_mm: f64,
    /// Copper clearance in millimeters.
    clearance_mm: f64,
    /// Via outer diameter in millimeters.
    via_size_mm: f64,
    /// Via drill diameter in millimeters.
    via_drill_mm: f64,
    /// Allowed routing copper layers (never includes `In1.Cu`).
    allowed_layers: Vec<CopperLayer>,
}

/// Mutable Stage 3 route snapshot tracked across PathFinder rip-up iterations.
#[derive(Debug, Clone)]
struct Stage3NetState {
    /// Current routed segments for this Stage 3 net.
    segments: Vec<TrackSegment>,
    /// Current routed vias for this Stage 3 net.
    vias: Vec<ViaDef>,
    /// Grid cells `(layer_idx, cell)` currently occupied by this net.
    occupied_cells: BTreeSet<(usize, usize)>,
}

/// Parses `toml_text`, runs 3-stage octilinear routing with optional lockfile replay, and lints the board.
pub fn route_layout_toml(
    toml_text: &str,
    existing_lock: Option<&LayoutLockfile>,
) -> RouteResult<RouteOutput> {
    let spec = LayoutSpec::from_toml_str(toml_text)?;
    let digest = sha256_hex(toml_text.as_bytes());
    route_layout(&spec, &digest, existing_lock)
}

/// Routes a validated [`LayoutSpec`] through Stage 1 -> Stage 2 -> Stage 3 and verifies 7-Rule compliance.
pub fn route_layout(
    spec: &LayoutSpec,
    layout_toml_sha256: &str,
    existing_lock: Option<&LayoutLockfile>,
) -> RouteResult<RouteOutput> {
    spec.validate()?;

    if let Some(lock) = existing_lock
        && lock.schema_version != LOCKFILE_SCHEMA_VERSION
    {
        return Err(RouteError::LockfileInvalid {
            reason: format!(
                "unsupported lockfile schema_version {} (expected {LOCKFILE_SCHEMA_VERSION})",
                lock.schema_version
            ),
        });
    }

    let zones = build_stage1_zones(spec);
    let board = BoardModel::from_spec(spec, zones.clone());
    let net_params = resolve_net_params(spec);

    let placements: BTreeMap<String, LockedPlacement> = spec
        .components
        .iter()
        .map(|comp| {
            (
                comp.refdes.clone(),
                LockedPlacement {
                    at: round_point_mm(comp.at),
                    angle_deg: comp.angle_deg,
                    layer: comp.layer,
                    footprint_name: comp.footprint_name.clone(),
                    locked: comp.locked,
                },
            )
        })
        .collect();

    let mut frozen_tracks: Vec<CommittedTrack> = Vec::new();
    let mut frozen_vias: Vec<CommittedVia> = Vec::new();
    let mut routes: BTreeMap<String, LockedNetRoute> = BTreeMap::new();
    let mut replayed_stage12_nets: BTreeSet<String> = BTreeSet::new();
    let mut diff_pair_skews_mm: BTreeMap<String, f64> = BTreeMap::new();
    let mut bus_skews_mm: BTreeMap<String, f64> = BTreeMap::new();

    // Replay unchanged Stage 1 and Stage 2 routes verbatim before routing remaining nets.
    if let Some(lock) = existing_lock {
        replay_unchanged_stage12_routes(
            spec,
            &board,
            &net_params,
            &placements,
            lock,
            &mut frozen_tracks,
            &mut frozen_vias,
            &mut routes,
            &mut replayed_stage12_nets,
        );
    }

    // Stage 1: Route remaining power/ground/decoupling nets and freeze Stage 1 copper.
    let stage1_nets: Vec<String> = net_params
        .values()
        .filter(|p| p.stage == RoutingStage::Stage1 && !routes.contains_key(&p.name))
        .map(|p| p.name.clone())
        .collect();
    for net_name in stage1_nets {
        let params = &net_params[&net_name];
        let (raw_segs, raw_vias) = route_stage1_net(&board, params, &frozen_tracks, &frozen_vias)?;
        let (segments, vias) = post_route_cleanup(&board, &net_name, raw_segs, raw_vias);
        commit_frozen_route(
            &board,
            params,
            segments,
            vias,
            &mut frozen_tracks,
            &mut frozen_vias,
            &mut routes,
        );
    }

    // Stage 2: Route coupled differential pairs, then remaining Stage 2 high-speed/bus nets, and freeze.
    let mut sorted_diff_pairs: Vec<&DiffPairSpec> = spec.diff_pairs.iter().collect();
    sorted_diff_pairs.sort_by(|a, b| a.name.cmp(&b.name));
    let mut diff_pair_nets: BTreeSet<String> = BTreeSet::new();

    for diff_pair in sorted_diff_pairs {
        diff_pair_nets.insert(diff_pair.pos_net.clone());
        diff_pair_nets.insert(diff_pair.neg_net.clone());

        if routes.contains_key(&diff_pair.pos_net) && routes.contains_key(&diff_pair.neg_net) {
            let len_p = routes[&diff_pair.pos_net].length_mm;
            let len_n = routes[&diff_pair.neg_net].length_mm;
            diff_pair_skews_mm.insert(diff_pair.name.clone(), (len_p - len_n).abs());
            continue;
        }

        let pos_params = &net_params[&diff_pair.pos_net];
        let neg_params = &net_params[&diff_pair.neg_net];
        let clearance = pos_params.clearance_mm.max(neg_params.clearance_mm);
        let dp_route = route_diff_pair(
            &board,
            diff_pair,
            clearance,
            pos_params.via_size_mm,
            pos_params.via_drill_mm,
            &frozen_tracks,
            &frozen_vias,
        )?;
        diff_pair_skews_mm.insert(diff_pair.name.clone(), dp_route.skew_mm);
        commit_frozen_route(
            &board,
            pos_params,
            dp_route.pos_segments,
            Vec::new(),
            &mut frozen_tracks,
            &mut frozen_vias,
            &mut routes,
        );
        commit_frozen_route(
            &board,
            neg_params,
            dp_route.neg_segments,
            Vec::new(),
            &mut frozen_tracks,
            &mut frozen_vias,
            &mut routes,
        );
    }

    let mut stage2_order: Vec<String> = Vec::new();
    let mut stage2_seen: BTreeSet<String> = BTreeSet::new();
    for bus in &spec.buses {
        if bus.stage == RoutingStage::Stage2 {
            for net_name in &bus.nets {
                if net_params
                    .get(net_name)
                    .is_some_and(|p| p.stage == RoutingStage::Stage2)
                    && !diff_pair_nets.contains(net_name)
                    && !routes.contains_key(net_name)
                    && stage2_seen.insert(net_name.clone())
                {
                    stage2_order.push(net_name.clone());
                }
            }
        }
    }
    for params in net_params.values() {
        if params.stage == RoutingStage::Stage2
            && !diff_pair_nets.contains(&params.name)
            && !routes.contains_key(&params.name)
            && stage2_seen.insert(params.name.clone())
        {
            stage2_order.push(params.name.clone());
        }
    }

    for net_name in stage2_order {
        let params = &net_params[&net_name];
        let (raw_segs, raw_vias) =
            route_multipin_net(&board, params, &frozen_tracks, &frozen_vias, None)?;
        let (segments, vias) = post_route_cleanup(&board, &net_name, raw_segs, raw_vias);
        commit_frozen_route(
            &board,
            params,
            segments,
            vias,
            &mut frozen_tracks,
            &mut frozen_vias,
            &mut routes,
        );
    }

    tune_stage2_buses(
        spec,
        &board,
        &net_params,
        &diff_pair_nets,
        &replayed_stage12_nets,
        &mut frozen_tracks,
        &frozen_vias,
        &mut routes,
        &mut bus_skews_mm,
    );

    // Stage 3: Deterministic negotiated-congestion PathFinder rip-up and reroute.
    let stage3_nets: Vec<&NetParams> = net_params
        .values()
        .filter(|p| {
            p.stage == RoutingStage::Stage3
                && !routes.contains_key(&p.name)
                && board.pads_for_net(&p.name).len() >= 2
        })
        .collect();

    let (stage3_routes, pathfinder_iterations) = run_stage3_pathfinder(
        &board,
        &stage3_nets,
        &frozen_tracks,
        &frozen_vias,
        spec.board.max_pathfinder_iterations,
    )?;

    for (net_name, state) in stage3_routes {
        let params = &net_params[&net_name];
        let (merged_segs, pruned_vias) =
            post_route_cleanup(&board, &net_name, state.segments, state.vias);
        let length_mm = total_segments_length(&merged_segs);
        routes.insert(
            net_name.clone(),
            LockedNetRoute {
                stage: params.stage,
                width_mm: params.width_mm,
                via_size_mm: params.via_size_mm,
                via_drill_mm: params.via_drill_mm,
                pad_anchors: pad_anchors_for_net(&board, &net_name),
                segments: merged_segs,
                vias: pruned_vias,
                length_mm,
            },
        );
    }

    // Flatten routed copper in canonical deterministic net order and verify angle invariant.
    let mut all_tracks = Vec::new();
    let mut all_vias = Vec::new();
    let mut stage1_segments = 0_usize;
    let mut stage2_segments = 0_usize;
    let mut stage3_segments = 0_usize;
    let mut total_track_length_mm = 0.0_f64;

    for route in routes.values() {
        match route.stage {
            RoutingStage::Stage1 => stage1_segments += route.segments.len(),
            RoutingStage::Stage2 => stage2_segments += route.segments.len(),
            RoutingStage::Stage3 => stage3_segments += route.segments.len(),
        }
        total_track_length_mm += route.length_mm;
        all_tracks.extend(route.segments.iter().cloned());
        all_vias.extend(route.vias.iter().cloned());
    }

    let min_bend_angle_deg = compute_board_min_bend_angle_deg(&all_tracks);
    if let Some(min_ang) = min_bend_angle_deg
        && min_ang < MIN_VALID_BEND_ANGLE_DEG
    {
        return Err(RouteError::AngleInvariantViolated {
            min_angle_deg: min_ang,
        });
    }

    // Synthesize KiCad 10 DesignIr and fail-closed on OwO 7-Rule lint errors.
    let design = build_design_ir(spec, zones.clone(), all_tracks, all_vias)?;
    let lint_report = lint_design(&design, &LintConfig::owo_defaults());
    if !lint_report.passed {
        let summary = lint_report
            .findings
            .iter()
            .filter(|f| f.severity == LintSeverity::Error)
            .map(|f| format!("{}: {}", f.code, f.message))
            .collect::<Vec<_>>()
            .join("; ");
        return Err(RouteError::LintFailed {
            error_count: lint_report.error_count,
            summary,
        });
    }

    let max_diff_pair_skew_mm =
        round_metric_6(diff_pair_skews_mm.values().copied().fold(0.0_f64, f64::max));
    let diff_pair_skews_mm = diff_pair_skews_mm
        .into_iter()
        .map(|(k, v)| (k, round_metric_6(v)))
        .collect();
    let bus_skews_mm = bus_skews_mm
        .into_iter()
        .map(|(k, v)| (k, round_metric_6(v)))
        .collect();
    let min_bend_angle_deg = min_bend_angle_deg.map(round_metric_6);
    let total_track_length_mm = round_metric_6(total_track_length_mm);

    let metrics = RoutingMetrics {
        min_bend_angle_deg,
        max_diff_pair_skew_mm,
        diff_pair_skews_mm,
        bus_skews_mm,
        iterations: pathfinder_iterations,
        stage1_segments,
        stage2_segments,
        stage3_segments,
        total_vias: design.vias.len(),
        total_track_length_mm,
    };

    let lockfile = LayoutLockfile {
        schema_version: LOCKFILE_SCHEMA_VERSION,
        project_name: spec.board.project_name.clone(),
        layout_toml_sha256: layout_toml_sha256.to_owned(),
        placements,
        routes,
        zones,
        metrics,
    };

    Ok(RouteOutput {
        lockfile,
        design,
        net_classes: spec.net_classes.clone(),
        lint_report,
        replayed_stage12_nets,
    })
}

/// Computes the deterministic sorted pad anchor list for `net_name`.
fn pad_anchors_for_net(board: &BoardModel, net_name: &str) -> Vec<LockedPadAnchor> {
    board
        .pads_for_net(net_name)
        .into_iter()
        .map(|pad| LockedPadAnchor {
            refdes: pad.refdes.clone(),
            pad_number: pad.number.clone(),
            center: pad.center,
            connectable_layers: pad.connectable_layers(),
        })
        .collect()
}

/// Appends keepout-clipped ground copper pour zones for `layer` (`RULE-027`).
fn push_ground_plane_zones(
    zones: &mut Vec<CopperZone>,
    inner_rect: RectMm,
    keepout_polys: &[Vec<PointMm>],
    ground_net: &str,
    layer: CopperLayer,
    base_name: &str,
) {
    let clipped =
        clip_zone_rect_against_keepouts(inner_rect, keepout_polys, ZONE_KEEPOUT_MARGIN_MM);
    for (idx, poly) in clipped.into_iter().enumerate() {
        let name = if idx == 0 {
            base_name.to_owned()
        } else {
            format!("{base_name}_{}", idx + 1)
        };
        zones.push(CopperZone {
            name: Some(name),
            net: ground_net.to_owned(),
            layer,
            priority: 0,
            clearance_mm: DEFAULT_ZONE_CLEARANCE_MM,
            min_thickness_mm: DEFAULT_ZONE_MIN_THICKNESS_MM,
            polygon: poly,
            filled_polygons: Vec::new(),
        });
    }
}

/// Builds sorted Stage 1 copper pour zones (`In1.Cu` solid `GND` plane + `In2.Cu` power/GND fill), clipped outside keepouts.
fn build_stage1_zones(spec: &LayoutSpec) -> Vec<CopperZone> {
    let board_poly = spec.board.outline_polygon();
    let bounds = polygon_bounds(&board_poly)
        .unwrap_or_else(|| RectMm::new(0.0, 0.0, spec.board.width_mm, spec.board.height_mm));
    let inset = spec.board.edge_clearance_mm
        + ZONE_EDGE_EXTRA_INSET_MM
        + spec.board.corner_radius_mm * ROUNDED_CORNER_INSET_FACTOR;

    let Some(inner_rect) = intersect_rects_checked(
        bounds,
        RectMm::new(
            bounds.x_min + inset,
            bounds.y_min + inset,
            bounds.x_max - inset,
            bounds.y_max - inset,
        ),
        MIN_CLIPPED_ZONE_DIM_MM,
    ) else {
        return Vec::new();
    };
    if !(bounds.x_max - inset > bounds.x_min + inset + MIN_CLIPPED_ZONE_DIM_MM
        && bounds.y_max - inset > bounds.y_min + inset + MIN_CLIPPED_ZONE_DIM_MM)
    {
        return Vec::new();
    }

    let keepouts_on = |layer: CopperLayer| -> Vec<Vec<PointMm>> {
        spec.keepouts
            .iter()
            .filter(|ko| ko.disallow_copperpour && ko.effective_layers().contains(&layer))
            .filter_map(|ko| ko.resolved_polygon())
            .collect()
    };

    let mut zones = Vec::new();

    let in1_keepouts = keepouts_on(CopperLayer::Inner1Cu);
    push_ground_plane_zones(
        &mut zones,
        inner_rect,
        &in1_keepouts,
        &spec.stackup.ground_net,
        CopperLayer::Inner1Cu,
        "L2_GND_REFERENCE_PLANE",
    );

    let mut sorted_pzs = spec.stackup.power_zones.clone();
    sorted_pzs.sort_by(|a, b| {
        a.layer
            .cmp(&b.layer)
            .then_with(|| b.priority.cmp(&a.priority))
            .then_with(|| a.net.cmp(&b.net))
            .then_with(|| a.name.cmp(&b.name))
    });
    for power_zone in sorted_pzs {
        let ko_polys = keepouts_on(power_zone.layer);
        let clipped_polys = if let Some(rect) = power_zone.rect {
            match intersect_rects_checked(rect, inner_rect, MIN_CLIPPED_ZONE_DIM_MM) {
                Some(clamped) => {
                    clip_zone_rect_against_keepouts(clamped, &ko_polys, ZONE_KEEPOUT_MARGIN_MM)
                }
                None => Vec::new(),
            }
        } else if let Some(poly) = power_zone.polygon {
            let safe_inside_board = poly.iter().all(|&pt| {
                point_in_polygon(pt, &board_poly)
                    && point_to_polygon_boundary_distance_mm(pt, &board_poly)
                        >= spec.board.edge_clearance_mm + ZONE_EDGE_EXTRA_INSET_MM - 1e-4
            });
            let clear_of_keepouts = ko_polys.iter().all(|kp| !polygons_overlap(&poly, kp));
            if safe_inside_board && clear_of_keepouts {
                vec![poly]
            } else if let Some(poly_bounds) = polygon_bounds(&poly)
                && let Some(clamped) =
                    intersect_rects_checked(poly_bounds, inner_rect, MIN_CLIPPED_ZONE_DIM_MM)
            {
                clip_zone_rect_against_keepouts(clamped, &ko_polys, ZONE_KEEPOUT_MARGIN_MM)
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };

        for (idx, poly) in clipped_polys.into_iter().enumerate() {
            let name = if idx == 0 {
                power_zone.name.clone()
            } else {
                format!("{}_{}", power_zone.name, idx + 1)
            };
            zones.push(CopperZone {
                name: Some(name),
                net: power_zone.net.clone(),
                layer: power_zone.layer,
                priority: power_zone.priority.max(1),
                clearance_mm: power_zone.clearance_mm,
                min_thickness_mm: power_zone.min_thickness_mm,
                polygon: poly,
                filled_polygons: Vec::new(),
            });
        }
    }

    if spec.stackup.in2_ground_fill {
        let in2_keepouts = keepouts_on(CopperLayer::Inner2Cu);
        push_ground_plane_zones(
            &mut zones,
            inner_rect,
            &in2_keepouts,
            &spec.stackup.ground_net,
            CopperLayer::Inner2Cu,
            "L3_GND_COMPLEMENT_FILL",
        );
    }

    zones.sort_by(|a, b| {
        a.layer
            .cmp(&b.layer)
            .then_with(|| b.priority.cmp(&a.priority))
            .then_with(|| a.net.cmp(&b.net))
            .then_with(|| a.name.cmp(&b.name))
    });
    zones
}

/// Resolves effective stage, width, clearance, via dimensions, and allowed layers for every declared net.
fn resolve_net_params(spec: &LayoutSpec) -> BTreeMap<String, NetParams> {
    let classes: BTreeMap<String, &NetClassSpec> = spec.net_class_map();
    let diff_pair_nets: BTreeMap<String, &DiffPairSpec> = spec
        .diff_pairs
        .iter()
        .flat_map(|dp| [(dp.pos_net.clone(), dp), (dp.neg_net.clone(), dp)])
        .collect();
    let bus_stages: BTreeMap<String, RoutingStage> = spec
        .buses
        .iter()
        .flat_map(|b| b.nets.iter().map(|n| (n.clone(), b.stage)))
        .collect();

    let mut params = BTreeMap::new();
    for net in &spec.nets {
        let dp_class = diff_pair_nets
            .get(&net.name)
            .and_then(|dp| dp.net_class.as_deref())
            .and_then(|name| classes.get(name).copied());
        let nc = dp_class.or_else(|| classes.get(&net.net_class).copied());
        let stage = if diff_pair_nets.contains_key(&net.name) {
            RoutingStage::Stage2
        } else if let Some(override_stage) = net.stage {
            override_stage
        } else if let Some(&bus_stage) = bus_stages.get(&net.name) {
            bus_stage
        } else if net.is_power || net.name == spec.stackup.ground_net {
            RoutingStage::Stage1
        } else {
            nc.map_or(RoutingStage::Stage3, |c| c.stage)
        };

        let width_mm = if let Some(dp) = diff_pair_nets.get(&net.name) {
            dp.width_mm
        } else {
            nc.map_or(PCBWAY_MIN_TRACK_WIDTH_MM, |c| c.width_mm)
        };
        let clearance_mm = nc.map_or(PCBWAY_MIN_CLEARANCE_MM, |c| c.clearance_mm);
        let via_size_mm = nc.map_or(DEFAULT_VIA_SIZE_MM, |c| c.via_size_mm);
        let via_drill_mm = nc.map_or(PCBWAY_MIN_DRILL_MM, |c| c.via_drill_mm);
        let allowed_layers = if let Some(dp) = diff_pair_nets.get(&net.name) {
            vec![dp.layer]
        } else {
            nc.map_or_else(
                || vec![CopperLayer::FrontCu, CopperLayer::BackCu],
                |c| c.allowed_layers.clone(),
            )
        };

        params.insert(
            net.name.clone(),
            NetParams {
                name: net.name.clone(),
                stage,
                width_mm,
                clearance_mm,
                via_size_mm,
                via_drill_mm,
                allowed_layers,
            },
        );
    }

    params
        .entry(spec.stackup.ground_net.clone())
        .or_insert_with(|| NetParams {
            name: spec.stackup.ground_net.clone(),
            stage: RoutingStage::Stage1,
            width_mm: DEFAULT_POWER_WIDTH_MM,
            clearance_mm: DEFAULT_POWER_CLEARANCE_MM,
            via_size_mm: DEFAULT_VIA_SIZE_MM,
            via_drill_mm: PCBWAY_MIN_DRILL_MM,
            allowed_layers: vec![CopperLayer::FrontCu, CopperLayer::BackCu],
        });

    params
}

/// Replays unchanged Stage 1 and Stage 2 routes verbatim from `existing_lock` after verifying pad signatures,
/// net-class geometry, plane containment, diff-pair skew budgets, and current obstacle clearance.
#[allow(clippy::too_many_arguments)]
fn replay_unchanged_stage12_routes(
    spec: &LayoutSpec,
    board: &BoardModel,
    net_params: &BTreeMap<String, NetParams>,
    current_placements: &BTreeMap<String, LockedPlacement>,
    existing_lock: &LayoutLockfile,
    frozen_tracks: &mut Vec<CommittedTrack>,
    frozen_vias: &mut Vec<CommittedVia>,
    routes: &mut BTreeMap<String, LockedNetRoute>,
    replayed_stage12_nets: &mut BTreeSet<String>,
) {
    let can_replay_net = |net_name: &str,
                          locked_route: &LockedNetRoute,
                          cur_tracks: &[CommittedTrack],
                          cur_vias: &[CommittedVia]|
     -> bool {
        let Some(params) = net_params.get(net_name) else {
            return false;
        };
        if params.stage != locked_route.stage
            || !matches!(
                locked_route.stage,
                RoutingStage::Stage1 | RoutingStage::Stage2
            )
        {
            return false;
        }
        // Verify exact pad anchor list (refdes, pad number, world center, connectable layers) matches.
        let current_anchors = pad_anchors_for_net(board, net_name);
        if locked_route.pad_anchors != current_anchors {
            return false;
        }
        // Verify trace width & via dimensions match current net-class specification.
        if (locked_route.width_mm - params.width_mm).abs() > 1e-6
            || (locked_route.via_size_mm - params.via_size_mm).abs() > 1e-6
            || (locked_route.via_drill_mm - params.via_drill_mm).abs() > 1e-6
        {
            return false;
        }
        for anchor in &current_anchors {
            let cur = current_placements.get(&anchor.refdes);
            let old = existing_lock.placements.get(&anchor.refdes);
            if cur.is_none() || cur != old {
                return false;
            }
        }
        let hard = HardObstacles {
            tracks: cur_tracks,
            vias: cur_vias,
        };
        for seg in &locked_route.segments {
            if seg.net != net_name
                || (seg.width_mm - params.width_mm).abs() > 1e-6
                || !params.allowed_layers.contains(&seg.layer)
                || !board.segment_clears_hard_obstacles(
                    SegmentCheck {
                        net: net_name,
                        layer: seg.layer,
                        start: seg.start,
                        end: seg.end,
                        width_mm: seg.width_mm,
                        clearance_mm: params.clearance_mm,
                    },
                    hard,
                )
            {
                return false;
            }
        }
        let is_plane_backed =
            locked_route.stage == RoutingStage::Stage1 && board.net_zones_connected(net_name);
        let zone_margin = params.via_size_mm * 0.5 + STAGE1_ZONE_VIA_MARGIN_EXTRA_MM;
        for via in &locked_route.vias {
            if via.net != net_name
                || (via.size_mm - params.via_size_mm).abs() > 1e-6
                || (via.drill_mm - params.via_drill_mm).abs() > 1e-6
                || !board.via_clears_hard_obstacles(
                    ViaCheck {
                        net: net_name,
                        at: via.at,
                        size_mm: via.size_mm,
                        drill_mm: via.drill_mm,
                        clearance_mm: params.clearance_mm,
                    },
                    hard,
                )
            {
                return false;
            }
            if is_plane_backed && !board.point_inside_net_zone(net_name, via.at, zone_margin) {
                return false;
            }
        }
        true
    };

    let mut pair_partner: BTreeMap<&str, (&str, &DiffPairSpec)> = BTreeMap::new();
    for dp in &spec.diff_pairs {
        pair_partner.insert(dp.pos_net.as_str(), (dp.neg_net.as_str(), dp));
        pair_partner.insert(dp.neg_net.as_str(), (dp.pos_net.as_str(), dp));
    }

    for target_stage in [RoutingStage::Stage1, RoutingStage::Stage2] {
        for (net_name, locked_route) in &existing_lock.routes {
            if locked_route.stage != target_stage || routes.contains_key(net_name) {
                continue;
            }
            if let Some(&(partner, dp_spec)) = pair_partner.get(net_name.as_str()) {
                let Some(partner_route) = existing_lock.routes.get(partner) else {
                    continue;
                };
                if !locked_route.vias.is_empty()
                    || !partner_route.vias.is_empty()
                    || !can_replay_net(net_name, locked_route, frozen_tracks, frozen_vias)
                    || !can_replay_net(partner, partner_route, frozen_tracks, frozen_vias)
                {
                    continue;
                }
                let skew = (total_segments_length(&locked_route.segments)
                    - total_segments_length(&partner_route.segments))
                .abs();
                if skew > dp_spec.max_skew_mm + 1e-6 {
                    continue;
                }
                let min_pair_center_sep = dp_spec.width_mm + dp_spec.gap_mm - DIFF_PAIR_GAP_TOL_MM;
                let pair_clear = locked_route.segments.iter().all(|sa| {
                    sa.layer == dp_spec.layer
                        && partner_route.segments.iter().all(|sb| {
                            sb.layer == dp_spec.layer
                                && segment_to_segment_distance_mm(
                                    sa.start, sa.end, sb.start, sb.end,
                                ) >= min_pair_center_sep
                        })
                });
                if pair_clear {
                    let p1 = &net_params[net_name];
                    commit_frozen_route(
                        board,
                        p1,
                        locked_route.segments.clone(),
                        locked_route.vias.clone(),
                        frozen_tracks,
                        frozen_vias,
                        routes,
                    );
                    let p2 = &net_params[partner];
                    commit_frozen_route(
                        board,
                        p2,
                        partner_route.segments.clone(),
                        partner_route.vias.clone(),
                        frozen_tracks,
                        frozen_vias,
                        routes,
                    );
                    replayed_stage12_nets.insert(net_name.clone());
                    replayed_stage12_nets.insert(partner.to_owned());
                }
            } else if can_replay_net(net_name, locked_route, frozen_tracks, frozen_vias) {
                let params = &net_params[net_name];
                commit_frozen_route(
                    board,
                    params,
                    locked_route.segments.clone(),
                    locked_route.vias.clone(),
                    frozen_tracks,
                    frozen_vias,
                    routes,
                );
                replayed_stage12_nets.insert(net_name.clone());
            }
        }
    }
}

/// Commits a Stage 1 or Stage 2 net into immutable frozen copper and the lockfile routes map.
fn commit_frozen_route(
    board: &BoardModel,
    params: &NetParams,
    segments: Vec<TrackSegment>,
    vias: Vec<ViaDef>,
    frozen_tracks: &mut Vec<CommittedTrack>,
    frozen_vias: &mut Vec<CommittedVia>,
    routes: &mut BTreeMap<String, LockedNetRoute>,
) {
    for seg in &segments {
        frozen_tracks.push(CommittedTrack::new(seg.clone(), params.clearance_mm));
    }
    for via in &vias {
        frozen_vias.push(CommittedVia {
            via: via.clone(),
            clearance_mm: params.clearance_mm,
        });
    }
    let length_mm = total_segments_length(&segments);
    routes.insert(
        params.name.clone(),
        LockedNetRoute {
            stage: params.stage,
            width_mm: params.width_mm,
            via_size_mm: params.via_size_mm,
            via_drill_mm: params.via_drill_mm,
            pad_anchors: pad_anchors_for_net(board, &params.name),
            segments,
            vias,
            length_mm,
        },
    );
}

/// Applies safe 45-degree trombone length tuning on 2-pin single-layer non-diff-pair Stage 2 bus members.
#[allow(clippy::too_many_arguments)]
fn tune_stage2_buses(
    spec: &LayoutSpec,
    board: &BoardModel,
    net_params: &BTreeMap<String, NetParams>,
    diff_pair_nets: &BTreeSet<String>,
    replayed_stage12_nets: &BTreeSet<String>,
    frozen_tracks: &mut Vec<CommittedTrack>,
    frozen_vias: &[CommittedVia],
    routes: &mut BTreeMap<String, LockedNetRoute>,
    bus_skews_mm: &mut BTreeMap<String, f64>,
) {
    for bus in &spec.buses {
        let mut member_lengths: Vec<(String, f64)> = Vec::new();
        for net_name in &bus.nets {
            if let Some(route) = routes.get(net_name) {
                member_lengths.push((net_name.clone(), route.length_mm));
            }
        }
        if member_lengths.len() < 2 {
            continue;
        }
        let max_len = member_lengths
            .iter()
            .map(|(_, l)| *l)
            .fold(0.0_f64, f64::max);
        if let Some(max_skew) = bus.max_skew_mm {
            for (net_name, len) in &mut member_lengths {
                let current_delta = max_len - *len;
                let eligible = current_delta > max_skew
                    && !replayed_stage12_nets.contains(net_name)
                    && !diff_pair_nets.contains(net_name)
                    && board.pads_for_net(net_name).len() == 2;
                if !eligible {
                    continue;
                }
                let Some(route) = routes.get_mut(net_name) else {
                    continue;
                };
                if !route.vias.is_empty() || route.segments.is_empty() {
                    continue;
                }
                let layer = route.segments[0].layer;
                let width = route.segments[0].width_mm;
                let contiguous = route.segments.iter().all(|s| s.layer == layer)
                    && route
                        .segments
                        .windows(2)
                        .all(|w| w[0].end.approx_eq(w[1].start, COINCIDENT_EPS_MM));
                if !contiguous {
                    continue;
                }
                let params = &net_params[net_name];
                let other_frozen: Vec<CommittedTrack> = frozen_tracks
                    .iter()
                    .filter(|t| t.segment.net != *net_name)
                    .cloned()
                    .collect();
                let poly = segments_to_polyline(&route.segments);
                let tuned = lengthen_polyline_with_45deg_trombone(
                    board,
                    net_name,
                    layer,
                    width,
                    params.clearance_mm,
                    &poly,
                    current_delta,
                    max_skew,
                    None,
                    HardObstacles {
                        tracks: &other_frozen,
                        vias: frozen_vias,
                    },
                );
                let new_segs = polyline_to_segments(&tuned, width, layer, net_name);
                let new_len = round_metric_6(polyline_length_mm(&tuned));
                if (max_len - new_len).abs() < current_delta {
                    frozen_tracks.retain(|t| t.segment.net != *net_name);
                    for seg in &new_segs {
                        frozen_tracks.push(CommittedTrack::new(seg.clone(), params.clearance_mm));
                    }
                    route.segments = new_segs;
                    route.length_mm = new_len;
                    *len = new_len;
                }
            }
        }
        let min_l = member_lengths
            .iter()
            .map(|(_, l)| *l)
            .fold(f64::INFINITY, f64::min);
        let max_l = member_lengths
            .iter()
            .map(|(_, l)| *l)
            .fold(0.0_f64, f64::max);
        bus_skews_mm.insert(bus.name.clone(), (max_l - min_l).max(0.0));
    }
}

/// Routes a Stage 1 net (plane return/power vias for zone-backed SMD pads, or direct decoupling tracks).
fn route_stage1_net(
    board: &BoardModel,
    params: &NetParams,
    frozen_tracks: &[CommittedTrack],
    frozen_vias: &[CommittedVia],
) -> RouteResult<(Vec<TrackSegment>, Vec<ViaDef>)> {
    let pads = board.pads_for_net(&params.name);
    if pads.len() < 2 {
        return Ok((Vec::new(), Vec::new()));
    }

    if !board.net_zones_connected(&params.name) {
        return route_multipin_net(board, params, frozen_tracks, frozen_vias, None);
    }

    let mut local_tracks: Vec<CommittedTrack> = frozen_tracks.to_vec();
    let mut local_vias: Vec<CommittedVia> = frozen_vias.to_vec();
    let mut out_segments: Vec<TrackSegment> = Vec::new();
    let mut out_vias: Vec<ViaDef> = Vec::new();
    let mut uncovered_pad_indices: Vec<usize> = Vec::new();
    let mut covered_anchors: Vec<(PointMm, Vec<CopperLayer>)> = Vec::new();

    let zone_margin = params.via_size_mm * 0.5 + STAGE1_ZONE_VIA_MARGIN_EXTRA_MM;

    for (idx, pad) in pads.iter().enumerate() {
        if pad.kind == PadKind::ThruHole
            && board.point_inside_net_zone(&params.name, pad.center, STAGE1_THT_ZONE_MARGIN_MM)
        {
            covered_anchors.push((pad.center, pad.connectable_layers()));
            continue;
        }

        if let Some((stub_segs, via)) = find_stage1_plane_via_stub(
            board,
            pad,
            params,
            zone_margin,
            &local_tracks,
            &local_vias,
            &out_segments,
        ) {
            for seg in &stub_segs {
                local_tracks.push(CommittedTrack::new(seg.clone(), params.clearance_mm));
            }
            local_vias.push(CommittedVia {
                via: via.clone(),
                clearance_mm: params.clearance_mm,
            });
            covered_anchors.push((via.at, vec![CopperLayer::FrontCu, CopperLayer::BackCu]));
            out_segments.extend(stub_segs);
            out_vias.push(via);
        } else {
            uncovered_pad_indices.push(idx);
        }
    }

    for pad_idx in uncovered_pad_indices {
        let pad = pads[pad_idx];
        let target = covered_anchors
            .iter()
            .min_by(|a, b| {
                pad.center
                    .distance_to(a.0)
                    .total_cmp(&pad.center.distance_to(b.0))
            })
            .cloned();
        let Some((goal_pt, goal_layers)) = target else {
            return route_multipin_net(board, params, frozen_tracks, frozen_vias, None);
        };
        let req = AStarRequest {
            net: &params.name,
            width_mm: params.width_mm,
            clearance_mm: params.clearance_mm,
            via_size_mm: params.via_size_mm,
            via_drill_mm: params.via_drill_mm,
            allowed_layers: &params.allowed_layers,
            start: pad.center,
            start_layers: &pad.connectable_layers(),
            start_forced_dir: None,
            goal: goal_pt,
            goal_layers: &goal_layers,
            goal_forced_dir: None,
            start_incident_neighbors: BTreeMap::new(),
            goal_incident_neighbors: collect_incident_neighbors(goal_pt, &out_segments),
            same_net_tracks: &out_segments,
        };
        let path =
            octilinear_astar(board, &req, &local_tracks, &local_vias, None).ok_or_else(|| {
                RouteError::Unroutable {
                    net: params.name.clone(),
                    stage: RoutingStage::Stage1,
                    reason: format!(
                        "could not connect Stage 1 pad `{}.{}` to plane anchor",
                        pad.refdes, pad.number
                    ),
                }
            })?;
        for seg in &path.segments {
            local_tracks.push(CommittedTrack::new(seg.clone(), params.clearance_mm));
        }
        for via in &path.vias {
            local_vias.push(CommittedVia {
                via: via.clone(),
                clearance_mm: params.clearance_mm,
            });
        }
        covered_anchors.push((pad.center, pad.connectable_layers()));
        out_segments.extend(path.segments);
        out_vias.extend(path.vias);
    }

    Ok((out_segments, out_vias))
}

/// Finds the shortest clean Stage 1 octilinear stub + through-via from an SMD pad into its plane zone.
fn find_stage1_plane_via_stub(
    board: &BoardModel,
    pad: &crate::obstacles::WorldPad,
    params: &NetParams,
    zone_margin_mm: f64,
    hard_tracks: &[CommittedTrack],
    hard_vias: &[CommittedVia],
    same_net_segments: &[TrackSegment],
) -> Option<(Vec<TrackSegment>, ViaDef)> {
    let stub_layers: Vec<CopperLayer> = pad
        .connectable_layers()
        .into_iter()
        .filter(|l| params.allowed_layers.contains(l))
        .collect();
    let layer = *stub_layers.first()?;

    let (cx, cy) = board.world_to_nearest_grid(pad.center);
    let max_steps = (STAGE1_VIA_SEARCH_MAX_MM / board.grid_pitch_mm).ceil() as i32;

    let mut candidates: Vec<(u64, usize, usize, PointMm)> = Vec::new();
    for dy in -max_steps..=max_steps {
        for dx in -max_steps..=max_steps {
            let Some((gx, gy)) = board.offset_grid_cell(cx, cy, dx, dy) else {
                continue;
            };
            let pt = board.grid_to_world(gx, gy);
            let dist = pad.center.distance_to(pt);
            if !(STAGE1_VIA_MIN_OFFSET_MM..=STAGE1_VIA_SEARCH_MAX_MM).contains(&dist) {
                continue;
            }
            candidates.push(((dist * COORD_ROUND_SCALE).round() as u64, gx, gy, pt));
        }
    }
    candidates.sort_by_key(|&(d, gx, gy, _)| (d, gx, gy));

    let hard = HardObstacles {
        tracks: hard_tracks,
        vias: hard_vias,
    };

    for (_, _, _, via_pt) in candidates {
        if !board.point_inside_net_zone(&params.name, via_pt, zone_margin_mm) {
            continue;
        }
        if !board.via_clears_hard_obstacles(
            ViaCheck {
                net: &params.name,
                at: via_pt,
                size_mm: params.via_size_mm,
                drill_mm: params.via_drill_mm,
                clearance_mm: params.clearance_mm,
            },
            hard,
        ) {
            continue;
        }
        let allowed_endpoints = [pad.center, via_pt];
        for leg in octilinear_doglegs(pad.center, via_pt) {
            if leg.len() < 2 {
                continue;
            }
            let clear = leg.windows(2).all(|w| {
                board.segment_clears_hard_obstacles(
                    SegmentCheck {
                        net: &params.name,
                        layer,
                        start: w[0],
                        end: w[1],
                        width_mm: params.width_mm,
                        clearance_mm: params.clearance_mm,
                    },
                    hard,
                ) && clears_same_net_segments(
                    w[0],
                    w[1],
                    layer,
                    same_net_segments,
                    &allowed_endpoints,
                )
            });
            if clear {
                let segs = polyline_to_segments(&leg, params.width_mm, layer, &params.name);
                if !segs.is_empty() {
                    let via = ViaDef {
                        at: via_pt,
                        size_mm: params.via_size_mm,
                        drill_mm: params.via_drill_mm,
                        layers: (CopperLayer::FrontCu, CopperLayer::BackCu),
                        net: params.name.clone(),
                    };
                    return Some((segs, via));
                }
            }
        }
    }
    None
}

/// Routes a 2-pin or multi-pin net as a clean non-branching daisy chain with zero `90 deg` corners.
fn route_multipin_net(
    board: &BoardModel,
    params: &NetParams,
    hard_tracks: &[CommittedTrack],
    hard_vias: &[CommittedVia],
    congestion: Option<&CongestionField<'_>>,
) -> RouteResult<(Vec<TrackSegment>, Vec<ViaDef>)> {
    let pads = board.pads_for_net(&params.name);
    if pads.len() < 2 {
        return Ok((Vec::new(), Vec::new()));
    }

    let mut remaining: Vec<usize> = (1..pads.len()).collect();
    let mut order = vec![0_usize];
    while !remaining.is_empty() {
        let last = pads[*order.last().unwrap_or(&0)].center;
        let mut best_pos = 0_usize;
        let mut best_dist = f64::INFINITY;
        for (pos, &cand_idx) in remaining.iter().enumerate() {
            let d = last.distance_to(pads[cand_idx].center);
            if d < best_dist - 1e-6 {
                best_dist = d;
                best_pos = pos;
            }
        }
        order.push(remaining.remove(best_pos));
    }

    let mut all_segments: Vec<TrackSegment> = Vec::new();
    let mut all_vias: Vec<ViaDef> = Vec::new();
    let mut local_hard_vias: Vec<CommittedVia> = hard_vias.to_vec();

    for win in order.windows(2) {
        let p_start = pads[win[0]];
        let p_goal = pads[win[1]];
        let start_neighbors = collect_incident_neighbors(p_start.center, &all_segments);
        let goal_neighbors = collect_incident_neighbors(p_goal.center, &all_segments);

        let req = AStarRequest {
            net: &params.name,
            width_mm: params.width_mm,
            clearance_mm: params.clearance_mm,
            via_size_mm: params.via_size_mm,
            via_drill_mm: params.via_drill_mm,
            allowed_layers: &params.allowed_layers,
            start: p_start.center,
            start_layers: &p_start.connectable_layers(),
            start_forced_dir: None,
            goal: p_goal.center,
            goal_layers: &p_goal.connectable_layers(),
            goal_forced_dir: None,
            start_incident_neighbors: start_neighbors,
            goal_incident_neighbors: goal_neighbors,
            same_net_tracks: &all_segments,
        };

        let path = octilinear_astar(board, &req, hard_tracks, &local_hard_vias, congestion)
            .ok_or_else(|| RouteError::Unroutable {
                net: params.name.clone(),
                stage: params.stage,
                reason: format!(
                    "no valid octilinear route between `{}.{}` and `{}.{}`",
                    p_start.refdes, p_start.number, p_goal.refdes, p_goal.number
                ),
            })?;

        for via in &path.vias {
            local_hard_vias.push(CommittedVia {
                via: via.clone(),
                clearance_mm: params.clearance_mm,
            });
        }
        all_segments.extend(path.segments);
        all_vias.extend(path.vias);
    }

    Ok((all_segments, all_vias))
}

/// Collects existing segment neighbor points incident to `anchor` grouped by copper layer.
fn collect_incident_neighbors(
    anchor: PointMm,
    segments: &[TrackSegment],
) -> BTreeMap<CopperLayer, Vec<PointMm>> {
    let mut map: BTreeMap<CopperLayer, Vec<PointMm>> = BTreeMap::new();
    for seg in segments {
        if seg.start.approx_eq(anchor, COINCIDENT_EPS_MM) {
            map.entry(seg.layer).or_default().push(seg.end);
        } else if seg.end.approx_eq(anchor, COINCIDENT_EPS_MM) {
            map.entry(seg.layer).or_default().push(seg.start);
        }
    }
    map
}

/// Runs deterministic Stage 3 PathFinder negotiated-congestion rip-up and reroute.
fn run_stage3_pathfinder(
    board: &BoardModel,
    stage3_nets: &[&NetParams],
    frozen_tracks: &[CommittedTrack],
    frozen_vias: &[CommittedVia],
    max_iterations: u32,
) -> RouteResult<(BTreeMap<String, Stage3NetState>, u32)> {
    if stage3_nets.is_empty() {
        return Ok((BTreeMap::new(), 0));
    }

    let mut layer_set = BTreeSet::new();
    for params in stage3_nets {
        for &layer in &params.allowed_layers {
            if layer != CopperLayer::Inner1Cu {
                layer_set.insert(layer);
            }
        }
    }
    let layers: Vec<CopperLayer> = layer_set.into_iter().collect();
    let num_cells = board.num_cells();
    let total_grid =
        layers
            .len()
            .checked_mul(num_cells)
            .ok_or_else(|| RouteError::SchemaValidation {
                field: "board.grid_pitch_mm".to_owned(),
                reason: "PathFinder congestion grid allocation overflowed usize".to_owned(),
            })?;

    let mut present_count = vec![0_u16; total_grid];
    let mut history_cost = vec![0.0_f64; total_grid];
    let mut current: BTreeMap<String, Stage3NetState> = BTreeMap::new();
    let params_by_name: BTreeMap<&str, &NetParams> =
        stage3_nets.iter().map(|p| (p.name.as_str(), *p)).collect();

    let mut conflicting_nets: BTreeSet<String> = BTreeSet::new();

    for iter in 1..=max_iterations {
        let present_factor =
            PATHFINDER_BASE_PRESENT_FACTOR + f64::from(iter - 1) * PATHFINDER_PRESENT_GROWTH;

        let to_route: Vec<String> = if iter == 1 {
            stage3_nets.iter().map(|p| p.name.clone()).collect()
        } else {
            conflicting_nets.iter().cloned().collect()
        };

        for net_name in to_route {
            if let Some(old_state) = current.remove(&net_name) {
                for &(lidx, cell) in &old_state.occupied_cells {
                    let flat = lidx * num_cells + cell;
                    if let Some(slot) = present_count.get_mut(flat) {
                        // saturating_sub - guards against underflow when ripping up a net's occupancy.
                        *slot = slot.saturating_sub(1);
                    }
                }
            }

            let params = params_by_name[net_name.as_str()];
            let cf = CongestionField {
                layers: &layers,
                present_count: &present_count,
                history_cost: &history_cost,
                present_factor,
                num_cells,
            };

            let (segments, vias) = if iter >= 2 {
                let mut combined_tracks = frozen_tracks.to_vec();
                let mut combined_vias = frozen_vias.to_vec();
                for (other_name, other_state) in &current {
                    let other_clr = params_by_name[other_name.as_str()].clearance_mm;
                    for seg in &other_state.segments {
                        combined_tracks.push(CommittedTrack::new(seg.clone(), other_clr));
                    }
                    for via in &other_state.vias {
                        combined_vias.push(CommittedVia {
                            via: via.clone(),
                            clearance_mm: other_clr,
                        });
                    }
                }
                match route_multipin_net(board, params, &combined_tracks, &combined_vias, Some(&cf))
                {
                    Ok(clean) => clean,
                    Err(_) => {
                        route_multipin_net(board, params, frozen_tracks, frozen_vias, Some(&cf))?
                    }
                }
            } else {
                route_multipin_net(board, params, frozen_tracks, frozen_vias, Some(&cf))?
            };

            let occupied_cells =
                collect_occupied_cells(board, &layers, &segments, &vias, params.clearance_mm);
            for &(lidx, cell) in &occupied_cells {
                let flat = lidx * num_cells + cell;
                if let Some(slot) = present_count.get_mut(flat) {
                    // saturating_add - caps occupancy count cleanly at u16::MAX.
                    *slot = slot.saturating_add(1);
                }
            }

            current.insert(
                net_name,
                Stage3NetState {
                    segments,
                    vias,
                    occupied_cells,
                },
            );
        }

        let (next_conflicts, conflict_cells) =
            detect_stage3_conflicts(board, &layers, &current, &params_by_name);

        if next_conflicts.is_empty() {
            return Ok((current, iter));
        }

        let hist_inc = PATHFINDER_HISTORY_STEP_PITCHES * board.grid_pitch_mm;
        for (lidx, cell) in conflict_cells {
            let flat = lidx * num_cells + cell;
            if let Some(h) = history_cost.get_mut(flat) {
                *h += hist_inc;
            }
        }
        conflicting_nets = next_conflicts;
    }

    let first_failed = conflicting_nets
        .into_iter()
        .next()
        .or_else(|| stage3_nets.first().map(|p| p.name.clone()))
        .unwrap_or_default();
    Err(RouteError::Unroutable {
        net: first_failed,
        stage: RoutingStage::Stage3,
        reason: format!(
            "Stage 3 PathFinder failed to resolve congestion within {max_iterations} iterations"
        ),
    })
}

/// Marks the grid cell containing `via_at` across all Stage 3 routing layers (`RULE-027`).
fn mark_via_cells(
    board: &BoardModel,
    layers: &[CopperLayer],
    via_at: PointMm,
    out: &mut BTreeSet<(usize, usize)>,
) {
    let (gx, gy) = board.world_to_nearest_grid(via_at);
    let cell = board.cell_index(gx, gy);
    for (lidx, _) in layers.iter().enumerate() {
        out.insert((lidx, cell));
    }
}

/// Checks via-to-segment clearance between `vias` and `segments`, recording contested cells (`RULE-027`).
fn check_vias_vs_segments(
    board: &BoardModel,
    layers: &[CopperLayer],
    vias: &[ViaDef],
    segments: &[TrackSegment],
    clearance_mm: f64,
    conflict_cells: &mut BTreeSet<(usize, usize)>,
) -> bool {
    let mut hit = false;
    for via in vias {
        for seg in segments {
            let req = via_to_segment_required_distance_mm(
                via.size_mm,
                via.drill_mm,
                seg.width_mm,
                clearance_mm,
            );
            if point_to_segment_distance_mm(via.at, seg.start, seg.end) < req {
                hit = true;
                mark_via_cells(board, layers, via.at, conflict_cells);
            }
        }
    }
    hit
}

/// Detects all exact geometric clearance conflicts among Stage 3 nets and collects contested cells.
fn detect_stage3_conflicts(
    board: &BoardModel,
    layers: &[CopperLayer],
    current: &BTreeMap<String, Stage3NetState>,
    params: &BTreeMap<&str, &NetParams>,
) -> (BTreeSet<String>, BTreeSet<(usize, usize)>) {
    let names: Vec<&String> = current.keys().collect();
    let mut conflicting = BTreeSet::new();
    let mut conflict_cells = BTreeSet::new();

    for i in 0..names.len() {
        for j in (i + 1)..names.len() {
            let na = names[i];
            let nb = names[j];
            let sa = &current[na];
            let sb = &current[nb];
            let clr = params[na.as_str()]
                .clearance_mm
                .max(params[nb.as_str()].clearance_mm);

            let mut pair_hit = false;

            for ta in &sa.segments {
                for tb in &sb.segments {
                    if ta.layer != tb.layer {
                        continue;
                    }
                    let req = ta.width_mm * 0.5 + tb.width_mm * 0.5 + clr + CLEARANCE_SAFETY_EPS_MM;
                    if segment_to_segment_distance_mm(ta.start, ta.end, tb.start, tb.end) < req {
                        pair_hit = true;
                        if let Some(lidx) = layers.iter().position(|&l| l == ta.layer) {
                            mark_segment_midpoint_cells(board, lidx, ta, &mut conflict_cells);
                            mark_segment_midpoint_cells(board, lidx, tb, &mut conflict_cells);
                        }
                    }
                }
            }

            if check_vias_vs_segments(
                board,
                layers,
                &sa.vias,
                &sb.segments,
                clr,
                &mut conflict_cells,
            ) {
                pair_hit = true;
            }
            if check_vias_vs_segments(
                board,
                layers,
                &sb.vias,
                &sa.segments,
                clr,
                &mut conflict_cells,
            ) {
                pair_hit = true;
            }

            for va in &sa.vias {
                for vb in &sb.vias {
                    let req = via_to_via_required_distance_mm(
                        va.size_mm,
                        va.drill_mm,
                        vb.size_mm,
                        vb.drill_mm,
                        false,
                        clr,
                    );
                    if va.at.distance_to(vb.at) < req {
                        pair_hit = true;
                        mark_via_cells(board, layers, va.at, &mut conflict_cells);
                    }
                }
            }

            if pair_hit {
                conflicting.insert(na.clone());
                conflicting.insert(nb.clone());
                for &cell in sa.occupied_cells.intersection(&sb.occupied_cells) {
                    conflict_cells.insert(cell);
                }
            }
        }
    }

    (conflicting, conflict_cells)
}

/// Marks the grid cells along a conflicting segment so PathFinder history cost rises across the corridor.
fn mark_segment_midpoint_cells(
    board: &BoardModel,
    lidx: usize,
    seg: &TrackSegment,
    out: &mut BTreeSet<(usize, usize)>,
) {
    let steps = ((seg.start.distance_to(seg.end) / board.grid_pitch_mm).ceil() as usize).max(1);
    for k in 0..=steps {
        let t = (k as f64) / (steps as f64);
        let pt = PointMm::new(
            seg.start.x + t * (seg.end.x - seg.start.x),
            seg.start.y + t * (seg.end.y - seg.start.y),
        );
        let (gx, gy) = board.world_to_nearest_grid(pt);
        out.insert((lidx, board.cell_index(gx, gy)));
    }
}

/// Merges consecutive collinear segments, deduplicates coincident vias, and prunes redundant vias.
fn post_route_cleanup(
    board: &BoardModel,
    net_name: &str,
    segments: Vec<TrackSegment>,
    vias: Vec<ViaDef>,
) -> (Vec<TrackSegment>, Vec<ViaDef>) {
    let has_zone = board.zones.iter().any(|z| z.net == net_name);

    let mut kept_vias: Vec<ViaDef> = Vec::with_capacity(vias.len());
    for via in vias {
        if kept_vias
            .iter()
            .any(|existing| existing.at.approx_eq(via.at, COINCIDENT_EPS_MM))
        {
            continue;
        }
        if has_zone {
            kept_vias.push(via);
            continue;
        }
        let mut touching_layers = BTreeSet::new();
        for seg in &segments {
            if seg.start.approx_eq(via.at, COINCIDENT_EPS_MM)
                || seg.end.approx_eq(via.at, COINCIDENT_EPS_MM)
            {
                touching_layers.insert(seg.layer);
            }
        }
        if touching_layers.len() >= 2 {
            kept_vias.push(via);
        }
    }

    let mut anchors: Vec<PointMm> = board
        .pads_for_net(net_name)
        .into_iter()
        .map(|p| p.center)
        .collect();
    anchors.extend(kept_vias.iter().map(|v| v.at));

    let merged = merge_collinear_segments(segments, &anchors);
    (merged, kept_vias)
}

/// Merges consecutive same-layer, same-width collinear segments that meet at non-anchor degree-2 vertices.
fn merge_collinear_segments(
    mut segments: Vec<TrackSegment>,
    anchors: &[PointMm],
) -> Vec<TrackSegment> {
    let mut changed = true;
    while changed {
        changed = false;
        'outer: for i in 0..segments.len() {
            for j in (i + 1)..segments.len() {
                let a = &segments[i];
                let b = &segments[j];
                if a.layer != b.layer || a.net != b.net || (a.width_mm - b.width_mm).abs() > 1e-6 {
                    continue;
                }
                let shared = if a.end.approx_eq(b.start, COINCIDENT_EPS_MM) {
                    Some((a.end, a.start, b.end))
                } else if a.end.approx_eq(b.end, COINCIDENT_EPS_MM) {
                    Some((a.end, a.start, b.start))
                } else if a.start.approx_eq(b.start, COINCIDENT_EPS_MM) {
                    Some((a.start, a.end, b.end))
                } else if a.start.approx_eq(b.end, COINCIDENT_EPS_MM) {
                    Some((a.start, a.end, b.start))
                } else {
                    None
                };
                let Some((vertex, end1, end2)) = shared else {
                    continue;
                };
                if anchors
                    .iter()
                    .any(|&ep| ep.approx_eq(vertex, COINCIDENT_EPS_MM))
                {
                    continue;
                }
                let degree = segments
                    .iter()
                    .filter(|s| {
                        s.layer == a.layer
                            && (s.start.approx_eq(vertex, COINCIDENT_EPS_MM)
                                || s.end.approx_eq(vertex, COINCIDENT_EPS_MM))
                    })
                    .count();
                if degree == 2
                    && interior_angle_deg(vertex, end1, end2)
                        .is_some_and(|ang| (180.0 - ang).abs() <= COLLINEAR_MERGE_TOL_DEG)
                {
                    let merged = TrackSegment {
                        start: round_point_mm(end1),
                        end: round_point_mm(end2),
                        width_mm: a.width_mm,
                        layer: a.layer,
                        net: a.net.clone(),
                    };
                    segments.remove(j);
                    segments[i] = merged;
                    changed = true;
                    break 'outer;
                }
            }
        }
    }
    segments
}

/// Computes total Euclidean trace length in millimeters across `segments`, rounded to 6 decimal places.
#[must_use]
fn total_segments_length(segments: &[TrackSegment]) -> f64 {
    round_metric_6(segments.iter().map(|s| s.start.distance_to(s.end)).sum())
}

/// Computes the minimum interior corner angle in degrees across all same-(layer, net) track junctions.
#[must_use]
fn compute_board_min_bend_angle_deg(tracks: &[TrackSegment]) -> Option<f64> {
    let mut grouped: BTreeMap<(CopperLayer, &str), Vec<&TrackSegment>> = BTreeMap::new();
    for seg in tracks {
        grouped
            .entry((seg.layer, seg.net.as_str()))
            .or_default()
            .push(seg);
    }

    let mut min_angle: Option<f64> = None;
    for segments in grouped.values() {
        for i in 0..segments.len() {
            for j in (i + 1)..segments.len() {
                let a = segments[i];
                let b = segments[j];
                for (va, other_a, vb, other_b) in [
                    (a.start, a.end, b.start, b.end),
                    (a.start, a.end, b.end, b.start),
                    (a.end, a.start, b.start, b.end),
                    (a.end, a.start, b.end, b.start),
                ] {
                    if va.approx_eq(vb, COINCIDENT_EPS_MM)
                        && let Some(angle) = interior_angle_deg(va, other_a, other_b)
                    {
                        min_angle = Some(match min_angle {
                            Some(prev) => prev.min(angle),
                            None => angle,
                        });
                    }
                }
            }
        }
    }
    min_angle
}

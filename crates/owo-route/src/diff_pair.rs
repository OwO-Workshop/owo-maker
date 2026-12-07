//! Stage 2 coupled `90 Ohm` differential-pair routing and `45 deg` octilinear trombone skew matching.

use std::collections::BTreeMap;

use owo_cad_core::ir::{CopperLayer, TrackSegment};
use owo_cad_core::units::{PointMm, point_to_segment_distance_mm};

use crate::error::{RouteError, RouteResult};
use crate::geom::{
    COINCIDENT_EPS_MM, MIN_VALID_BEND_ANGLE_DEG, polyline_length_mm, polyline_min_angle_deg,
    round_point_mm, segment_to_segment_distance_mm, simplify_collinear_polyline,
};
use crate::obstacles::{
    AStarRequest, BoardModel, CLEARANCE_SAFETY_EPS_MM, CommittedTrack, CommittedVia, DIR8_UNIT,
    HardObstacles, SegmentCheck, octilinear_astar, octilinear_dir, octilinear_doglegs,
    polyline_to_segments,
};
use crate::spec::{DiffPairSpec, RoutingStage};

/// Minimum straight margin left untouched at both ends of a segment before starting a `45 deg` trombone bump.
const TROMBONE_ENDPOINT_MARGIN_MM: f64 = 0.35;
/// Minimum flat top length floor in millimeters for a `45 deg` trapezoid trombone bump.
const TROMBONE_MIN_FLAT_FLOOR_MM: f64 = 0.50;
/// Extra spacing margin in millimeters added to `width + clearance` for trombone flat-top leg separation.
const TROMBONE_FLAT_MARGIN_MM: f64 = 0.15;
/// Minimum trombone bump height in millimeters so adjacent legs stay clear of self-clearance DRC.
const TROMBONE_MIN_HEIGHT_MM: f64 = 0.32;
/// Maximum trombone bump height in millimeters per single meander bump.
const TROMBONE_MAX_HEIGHT_MM: f64 = 2.50;
/// Fractional height backoff scales attempted when an obstacle blocks a full-height trombone bump.
const TROMBONE_HEIGHT_SCALES: [f64; 4] = [1.0, 0.75, 0.55, 0.35];
/// Probe offset in millimeters used to choose the trombone bulge side pointing away from a sibling trace.
const TROMBONE_SIDE_PROBE_MM: f64 = 0.50;
/// Minimum effective length gain in millimeters required to accept a trombone pass.
const TROMBONE_MIN_GAIN_MM: f64 = 0.005;
/// Maximum number of trombone bump passes per trace to guarantee deterministic termination.
const MAX_TROMBONE_PASSES: usize = 8;
/// Candidate breakout standoff distances in millimeters tried from pad pairs into the coupled trunk.
const BREAKOUT_STANDOFFS_MM: [f64; 4] = [2.0, 2.6, 1.5, 3.2];
/// Minimum trunk span in millimeters required to attempt a coupled centerline route.
const MIN_COUPLED_TRUNK_SPAN_MM: f64 = 1.0;
/// Minimum coupled trunk segment length in millimeters after parallel miter offsetting.
const MIN_OFFSET_SEG_MM: f64 = 0.04;
/// Minimum denominator `1 + n_prev . n_next` permitted for miter join offsetting (rejects near-180 reversals).
const MIN_MITER_DENOM: f64 = 0.1;
/// Minimum unit-direction cosine preserving forward orientation after miter offsetting.
const MIN_OFFSET_FORWARD_DOT: f64 = 0.99;
/// Numerical tolerance in millimeters when checking exact coupled intra-pair spacing (`width + gap`).
pub(crate) const DIFF_PAIR_GAP_TOL_MM: f64 = 0.005;

/// Result of routing a Stage 2 coupled differential pair.
#[derive(Debug, Clone)]
pub struct DiffPairRoute {
    /// Positive-leg copper segments (all on `dp.layer`, `dp.width_mm`).
    pub pos_segments: Vec<TrackSegment>,
    /// Negative-leg copper segments (all on `dp.layer`, `dp.width_mm`).
    pub neg_segments: Vec<TrackSegment>,
    /// Achieved intra-pair length skew `|len_pos - len_neg|` in millimeters.
    pub skew_mm: f64,
}

/// Computes the left unit normal `(-uy, ux)` for a unit direction `(ux, uy)`.
#[must_use]
const fn left_normal(u: (f64, f64)) -> (f64, f64) {
    (-u.1, u.0)
}

/// Offsets a simplified octilinear polyline laterally by signed `offset_mm` using exact `135 deg` miter joins.
#[must_use]
fn offset_octilinear_polyline(centerline: &[PointMm], offset_mm: f64) -> Option<Vec<PointMm>> {
    if centerline.len() < 2 {
        return None;
    }
    let mut seg_dirs: Vec<(f64, f64)> = Vec::with_capacity(centerline.len() - 1);
    for win in centerline.windows(2) {
        let dx = win[1].x - win[0].x;
        let dy = win[1].y - win[0].y;
        let len = dx.hypot(dy);
        if len <= COINCIDENT_EPS_MM {
            return None;
        }
        seg_dirs.push((dx / len, dy / len));
    }

    let mut out = Vec::with_capacity(centerline.len());
    let n0 = left_normal(seg_dirs[0]);
    out.push(round_point_mm(PointMm::new(
        centerline[0].x + offset_mm * n0.0,
        centerline[0].y + offset_mm * n0.1,
    )));

    // Exact miter intersection: V_i = C_i + offset * (n_{i-1} + n_i) / (1 + n_{i-1} . n_i).
    for i in 1..(centerline.len() - 1) {
        let n_prev = left_normal(seg_dirs[i - 1]);
        let n_next = left_normal(seg_dirs[i]);
        let denom = 1.0 + (n_prev.0 * n_next.0 + n_prev.1 * n_next.1);
        if denom <= MIN_MITER_DENOM {
            return None;
        }
        let mx = (n_prev.0 + n_next.0) / denom;
        let my = (n_prev.1 + n_next.1) / denom;
        out.push(round_point_mm(PointMm::new(
            centerline[i].x + offset_mm * mx,
            centerline[i].y + offset_mm * my,
        )));
    }

    let n_last = left_normal(*seg_dirs.last()?);
    let last_pt = *centerline.last()?;
    out.push(round_point_mm(PointMm::new(
        last_pt.x + offset_mm * n_last.0,
        last_pt.y + offset_mm * n_last.1,
    )));

    for (idx, win) in out.windows(2).enumerate() {
        let dx = win[1].x - win[0].x;
        let dy = win[1].y - win[0].y;
        let len = dx.hypot(dy);
        if len < MIN_OFFSET_SEG_MM {
            return None;
        }
        let dot = (dx / len) * seg_dirs[idx].0 + (dy / len) * seg_dirs[idx].1;
        if dot < MIN_OFFSET_FORWARD_DOT {
            return None;
        }
    }

    Some(out)
}

/// Validates that a polyline clears all hard obstacles, maintains `>= 135 deg` corners, and clears `sibling`.
#[must_use]
#[allow(clippy::too_many_arguments)]
fn validate_leg_polyline(
    board: &BoardModel,
    net: &str,
    layer: CopperLayer,
    width_mm: f64,
    clearance_mm: f64,
    poly: &[PointMm],
    sibling_poly: Option<(&[PointMm], f64)>,
    hard: HardObstacles<'_>,
) -> bool {
    if poly.len() < 2 {
        return false;
    }
    if let Some(min_ang) = polyline_min_angle_deg(poly)
        && min_ang < MIN_VALID_BEND_ANGLE_DEG
    {
        return false;
    }
    for win in poly.windows(2) {
        if win[0].distance_to(win[1]) <= COINCIDENT_EPS_MM {
            return false;
        }
        if !board.segment_clears_hard_obstacles(
            SegmentCheck {
                net,
                layer,
                start: win[0],
                end: win[1],
                width_mm,
                clearance_mm,
            },
            hard,
        ) {
            return false;
        }
    }
    for i in 0..(poly.len() - 1) {
        for j in (i + 2)..(poly.len() - 1) {
            let min_self_sep = width_mm + clearance_mm + CLEARANCE_SAFETY_EPS_MM;
            if segment_to_segment_distance_mm(poly[i], poly[i + 1], poly[j], poly[j + 1])
                < min_self_sep
            {
                return false;
            }
        }
    }
    if let Some((sibling, gap_mm)) = sibling_poly {
        let min_center_sep = width_mm + gap_mm - DIFF_PAIR_GAP_TOL_MM;
        for a in poly.windows(2) {
            for b in sibling.windows(2) {
                if segment_to_segment_distance_mm(a[0], a[1], b[0], b[1]) < min_center_sep {
                    return false;
                }
            }
        }
    }
    true
}

/// Inserts `45 deg` trapezoid trombone bumps along `poly` to reduce skew below `max_skew_mm`.
///
/// Stops as soon as `remaining <= max_skew_mm` and never accepts a bump that increases `|skew|`,
/// preventing trombone overshoot on tight budgets.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn lengthen_polyline_with_45deg_trombone(
    board: &BoardModel,
    net: &str,
    layer: CopperLayer,
    width_mm: f64,
    clearance_mm: f64,
    poly: &[PointMm],
    target_extra_mm: f64,
    max_skew_mm: f64,
    sibling_poly: Option<(&[PointMm], f64)>,
    hard: HardObstacles<'_>,
) -> Vec<PointMm> {
    let mut current = simplify_collinear_polyline(poly);
    let mut remaining = target_extra_mm;
    let extra_per_unit_height = 2.0 * (std::f64::consts::SQRT_2 - 1.0);
    let min_flat_mm =
        (width_mm + clearance_mm + TROMBONE_FLAT_MARGIN_MM).max(TROMBONE_MIN_FLAT_FLOOR_MM);

    for _pass in 0..MAX_TROMBONE_PASSES {
        if remaining <= max_skew_mm {
            break;
        }
        let mut seg_order: Vec<(usize, f64)> = current
            .windows(2)
            .enumerate()
            .map(|(idx, w)| (idx, w[0].distance_to(w[1])))
            .collect();
        seg_order.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

        let mut improved = false;
        for (seg_idx, seg_len) in seg_order {
            let avail_span = seg_len - 2.0 * TROMBONE_ENDPOINT_MARGIN_MM - min_flat_mm;
            if avail_span < 2.0 * TROMBONE_MIN_HEIGHT_MM {
                continue;
            }
            let a = current[seg_idx];
            let b = current[seg_idx + 1];
            let u = ((b.x - a.x) / seg_len, (b.y - a.y) / seg_len);
            let n_left = left_normal(u);
            let n_right = (-n_left.0, -n_left.1);
            let mid = PointMm::new((a.x + b.x) * 0.5, (a.y + b.y) * 0.5);

            // Prefer bulging away from the sibling leg so intra-pair spacing never narrows.
            let normals = if let Some((sibling, _)) = sibling_poly {
                let d_left = min_dist_to_polyline(
                    PointMm::new(
                        mid.x + n_left.0 * TROMBONE_SIDE_PROBE_MM,
                        mid.y + n_left.1 * TROMBONE_SIDE_PROBE_MM,
                    ),
                    sibling,
                );
                let d_right = min_dist_to_polyline(
                    PointMm::new(
                        mid.x + n_right.0 * TROMBONE_SIDE_PROBE_MM,
                        mid.y + n_right.1 * TROMBONE_SIDE_PROBE_MM,
                    ),
                    sibling,
                );
                if d_left >= d_right {
                    [n_left, n_right]
                } else {
                    [n_right, n_left]
                }
            } else {
                [n_left, n_right]
            };

            let max_h = (avail_span * 0.5).min(TROMBONE_MAX_HEIGHT_MM);
            let desired_h =
                (remaining / extra_per_unit_height).clamp(TROMBONE_MIN_HEIGHT_MM, max_h);

            'try_bump: for normal in normals {
                for &scale in &TROMBONE_HEIGHT_SCALES {
                    let h = desired_h * scale;
                    if h < TROMBONE_MIN_HEIGHT_MM {
                        continue;
                    }
                    let flat = min_flat_mm;
                    let total_bump_span = 2.0 * h + flat;
                    if total_bump_span > seg_len - 2.0 * TROMBONE_ENDPOINT_MARGIN_MM + 1e-6 {
                        continue;
                    }
                    let offset_start = (seg_len - total_bump_span) * 0.5;
                    let p1 = round_point_mm(PointMm::new(
                        a.x + u.0 * offset_start,
                        a.y + u.1 * offset_start,
                    ));
                    let p2 = round_point_mm(PointMm::new(
                        p1.x + u.0 * h + normal.0 * h,
                        p1.y + u.1 * h + normal.1 * h,
                    ));
                    let p3 = round_point_mm(PointMm::new(p2.x + u.0 * flat, p2.y + u.1 * flat));
                    let p4 = round_point_mm(PointMm::new(
                        p3.x + u.0 * h - normal.0 * h,
                        p3.y + u.1 * h - normal.1 * h,
                    ));

                    let mut candidate = Vec::with_capacity(current.len() + 4);
                    candidate.extend_from_slice(&current[..=seg_idx]);
                    candidate.push(p1);
                    candidate.push(p2);
                    candidate.push(p3);
                    candidate.push(p4);
                    candidate.extend_from_slice(&current[(seg_idx + 1)..]);
                    let candidate = simplify_collinear_polyline(&candidate);

                    if validate_leg_polyline(
                        board,
                        net,
                        layer,
                        width_mm,
                        clearance_mm,
                        &candidate,
                        sibling_poly,
                        hard,
                    ) {
                        let added = polyline_length_mm(&candidate) - polyline_length_mm(&current);
                        let new_abs_skew = (remaining - added).abs();
                        if added > TROMBONE_MIN_GAIN_MM && new_abs_skew < remaining {
                            current = candidate;
                            remaining = (remaining - added).max(0.0);
                            improved = true;
                            break 'try_bump;
                        }
                    }
                }
            }
            if improved {
                break;
            }
        }
        if !improved {
            break;
        }
    }

    current
}

/// Computes minimum distance from `pt` to any segment of `poly`.
#[must_use]
fn min_dist_to_polyline(pt: PointMm, poly: &[PointMm]) -> f64 {
    poly.windows(2)
        .map(|w| point_to_segment_distance_mm(pt, w[0], w[1]))
        .fold(f64::INFINITY, f64::min)
}

/// Picks the best cardinal breakout direction `Dir8` (`0, 2, 4, 6`) from `from` toward `to`.
#[must_use]
fn primary_cardinal_dir(from: PointMm, to: PointMm) -> u8 {
    let dx = to.x - from.x;
    let dy = to.y - from.y;
    if dx.abs() >= dy.abs() {
        if dx >= 0.0 { 0 } else { 4 }
    } else if dy >= 0.0 {
        2
    } else {
        6
    }
}

/// Builds a clean fan-in/fan-out dogleg whose start or end segment matches `required_dir`.
#[must_use]
fn pick_aligned_dogleg(
    from: PointMm,
    to: PointMm,
    required_dir: u8,
    match_at_end: bool,
) -> Option<Vec<PointMm>> {
    for leg in octilinear_doglegs(from, to) {
        if leg.len() < 2 {
            continue;
        }
        let seg_dir = if match_at_end {
            octilinear_dir(leg[leg.len() - 2], leg[leg.len() - 1])
        } else {
            octilinear_dir(leg[0], leg[1])
        };
        if seg_dir == Some(required_dir) {
            return Some(leg);
        }
    }
    None
}

/// Routes a Stage 2 coupled differential pair with `0.24/0.15 mm`-class geometry and `45 deg` trombone tuning.
pub fn route_diff_pair(
    board: &BoardModel,
    diff_pair: &DiffPairSpec,
    clearance_mm: f64,
    via_size_mm: f64,
    via_drill_mm: f64,
    hard_tracks: &[CommittedTrack],
    hard_vias: &[CommittedVia],
) -> RouteResult<DiffPairRoute> {
    let pos_pads = board.pads_for_net(&diff_pair.pos_net);
    let neg_pads = board.pads_for_net(&diff_pair.neg_net);
    if pos_pads.len() != 2 || neg_pads.len() != 2 {
        return Err(RouteError::Unroutable {
            net: diff_pair.name.clone(),
            stage: RoutingStage::Stage2,
            reason: format!(
                "differential pair `{}` requires exactly 2 pads per net (got {} pos, {} neg)",
                diff_pair.name,
                pos_pads.len(),
                neg_pads.len()
            ),
        });
    }

    // Fail closed if any of the 4 differential pads cannot connect on `diff_pair.layer`.
    for pad in pos_pads.iter().chain(neg_pads.iter()) {
        if !pad.connectable_layers().contains(&diff_pair.layer) {
            return Err(RouteError::Unroutable {
                net: diff_pair.name.clone(),
                stage: RoutingStage::Stage2,
                reason: format!(
                    "pad `{}.{}` is not connectable on differential pair layer {:?}",
                    pad.refdes, pad.number, diff_pair.layer
                ),
            });
        }
    }

    let p0 = pos_pads[0].center;
    let p1 = pos_pads[1].center;
    let (n0, n1) = if p0.distance_to(neg_pads[0].center) + p1.distance_to(neg_pads[1].center)
        <= p0.distance_to(neg_pads[1].center) + p1.distance_to(neg_pads[0].center)
    {
        (neg_pads[0].center, neg_pads[1].center)
    } else {
        (neg_pads[1].center, neg_pads[0].center)
    };

    let hard = HardObstacles {
        tracks: hard_tracks,
        vias: hard_vias,
    };

    let coupled = try_coupled_centerline_route(
        board,
        diff_pair,
        p0,
        p1,
        n0,
        n1,
        clearance_mm,
        via_size_mm,
        via_drill_mm,
        hard,
    );

    let (mut poly_p, mut poly_n) = match coupled {
        Some(pair) => pair,
        None => route_sequential_pair_fallback(
            board,
            diff_pair,
            p0,
            p1,
            n0,
            n1,
            clearance_mm,
            via_size_mm,
            via_drill_mm,
            hard,
        )?,
    };

    let len_p = polyline_length_mm(&poly_p);
    let len_n = polyline_length_mm(&poly_n);
    let mut skew = (len_p - len_n).abs();

    if skew > diff_pair.max_skew_mm {
        let pos_is_shorter = len_p < len_n;
        let (short_net, short_poly, long_poly) = if pos_is_shorter {
            (&diff_pair.pos_net, &poly_p, &poly_n)
        } else {
            (&diff_pair.neg_net, &poly_n, &poly_p)
        };
        let tuned = lengthen_polyline_with_45deg_trombone(
            board,
            short_net,
            diff_pair.layer,
            diff_pair.width_mm,
            clearance_mm,
            short_poly,
            skew,
            diff_pair.max_skew_mm,
            Some((long_poly, diff_pair.gap_mm)),
            hard,
        );
        if pos_is_shorter {
            poly_p = tuned;
        } else {
            poly_n = tuned;
        }
        skew = (polyline_length_mm(&poly_p) - polyline_length_mm(&poly_n)).abs();
    }

    if skew > diff_pair.max_skew_mm + 1e-6 {
        return Err(RouteError::DiffPairSkewExceeded {
            pair_name: diff_pair.name.clone(),
            actual_skew_mm: skew,
            max_skew_mm: diff_pair.max_skew_mm,
        });
    }

    let pos_segments = polyline_to_segments(
        &poly_p,
        diff_pair.width_mm,
        diff_pair.layer,
        &diff_pair.pos_net,
    );
    let neg_segments = polyline_to_segments(
        &poly_n,
        diff_pair.width_mm,
        diff_pair.layer,
        &diff_pair.neg_net,
    );
    Ok(DiffPairRoute {
        pos_segments,
        neg_segments,
        skew_mm: skew,
    })
}

/// Attempts coupled centerline routing with exact parallel `135 deg` miter offset legs.
#[allow(clippy::too_many_arguments)]
fn try_coupled_centerline_route(
    board: &BoardModel,
    diff_pair: &DiffPairSpec,
    p0: PointMm,
    p1: PointMm,
    n0: PointMm,
    n1: PointMm,
    clearance_mm: f64,
    via_size_mm: f64,
    via_drill_mm: f64,
    hard: HardObstacles<'_>,
) -> Option<(Vec<PointMm>, Vec<PointMm>)> {
    let half_offset = (diff_pair.width_mm + diff_pair.gap_mm) * 0.5;
    let m0 = PointMm::new((p0.x + n0.x) * 0.5, (p0.y + n0.y) * 0.5);
    let m1 = PointMm::new((p1.x + n1.x) * 0.5, (p1.y + n1.y) * 0.5);
    let trunk_dir = primary_cardinal_dir(m0, m1);
    let u0 = DIR8_UNIT[usize::from(trunk_dir)];
    let n_left = left_normal(u0);

    let dot_start = (p0.x - n0.x) * n_left.0 + (p0.y - n0.y) * n_left.1;
    let dot_end = (p1.x - n1.x) * n_left.0 + (p1.y - n1.y) * n_left.1;
    if dot_start * dot_end < -1e-6 {
        return None;
    }
    let dominant_dot = if dot_start.abs() >= dot_end.abs() {
        dot_start
    } else {
        dot_end
    };
    let pos_sign = if dominant_dot >= 0.0 { 1.0 } else { -1.0 };

    let allowed = [diff_pair.layer];
    let effective_width = 2.0 * diff_pair.width_mm + diff_pair.gap_mm;

    for &standoff in &BREAKOUT_STANDOFFS_MM {
        let t0 = round_point_mm(PointMm::new(m0.x + u0.0 * standoff, m0.y + u0.1 * standoff));
        let t1 = round_point_mm(PointMm::new(m1.x - u0.0 * standoff, m1.y - u0.1 * standoff));
        if t0.distance_to(t1) < MIN_COUPLED_TRUNK_SPAN_MM {
            continue;
        }

        let t0_p = round_point_mm(PointMm::new(
            t0.x + pos_sign * half_offset * n_left.0,
            t0.y + pos_sign * half_offset * n_left.1,
        ));
        let t0_n = round_point_mm(PointMm::new(
            t0.x - pos_sign * half_offset * n_left.0,
            t0.y - pos_sign * half_offset * n_left.1,
        ));
        let t1_p = round_point_mm(PointMm::new(
            t1.x + pos_sign * half_offset * n_left.0,
            t1.y + pos_sign * half_offset * n_left.1,
        ));
        let t1_n = round_point_mm(PointMm::new(
            t1.x - pos_sign * half_offset * n_left.0,
            t1.y - pos_sign * half_offset * n_left.1,
        ));

        let Some(fan_in_p) = pick_aligned_dogleg(p0, t0_p, trunk_dir, true) else {
            continue;
        };
        let Some(fan_in_n) = pick_aligned_dogleg(n0, t0_n, trunk_dir, true) else {
            continue;
        };
        let Some(fan_out_p) = pick_aligned_dogleg(t1_p, p1, trunk_dir, false) else {
            continue;
        };
        let Some(fan_out_n) = pick_aligned_dogleg(t1_n, n1, trunk_dir, false) else {
            continue;
        };

        let req = AStarRequest {
            net: &diff_pair.pos_net,
            width_mm: effective_width,
            clearance_mm,
            via_size_mm,
            via_drill_mm,
            allowed_layers: &allowed,
            start: t0,
            start_layers: &allowed,
            start_forced_dir: Some(trunk_dir),
            goal: t1,
            goal_layers: &allowed,
            goal_forced_dir: Some(trunk_dir),
            start_incident_neighbors: BTreeMap::new(),
            goal_incident_neighbors: BTreeMap::new(),
            same_net_tracks: &[],
        };
        let Some(center_path) = octilinear_astar(board, &req, hard.tracks, hard.vias, None) else {
            continue;
        };
        if center_path.segments.is_empty() || !center_path.vias.is_empty() {
            continue;
        }

        let centerline = segments_to_polyline(&center_path.segments);
        let Some(trunk_p) = offset_octilinear_polyline(&centerline, pos_sign * half_offset) else {
            continue;
        };
        let Some(trunk_n) = offset_octilinear_polyline(&centerline, -pos_sign * half_offset) else {
            continue;
        };

        let mut full_p = fan_in_p;
        full_p.extend_from_slice(&trunk_p[1..]);
        full_p.extend_from_slice(&fan_out_p[1..]);
        let full_p = simplify_collinear_polyline(&full_p);

        let mut full_n = fan_in_n;
        full_n.extend_from_slice(&trunk_n[1..]);
        full_n.extend_from_slice(&fan_out_n[1..]);
        let full_n = simplify_collinear_polyline(&full_n);

        if validate_leg_polyline(
            board,
            &diff_pair.pos_net,
            diff_pair.layer,
            diff_pair.width_mm,
            clearance_mm,
            &full_p,
            Some((&full_n, diff_pair.gap_mm)),
            hard,
        ) && validate_leg_polyline(
            board,
            &diff_pair.neg_net,
            diff_pair.layer,
            diff_pair.width_mm,
            clearance_mm,
            &full_n,
            Some((&full_p, diff_pair.gap_mm)),
            hard,
        ) {
            return Some((full_p, full_n));
        }
    }

    None
}

/// Fallback when pads have inverted polarity or cramped geometry: routes P then N sequentially on `diff_pair.layer`.
#[allow(clippy::too_many_arguments)]
fn route_sequential_pair_fallback(
    board: &BoardModel,
    diff_pair: &DiffPairSpec,
    p0: PointMm,
    p1: PointMm,
    n0: PointMm,
    n1: PointMm,
    clearance_mm: f64,
    via_size_mm: f64,
    via_drill_mm: f64,
    hard: HardObstacles<'_>,
) -> RouteResult<(Vec<PointMm>, Vec<PointMm>)> {
    let allowed = [diff_pair.layer];
    let req_p = AStarRequest {
        net: &diff_pair.pos_net,
        width_mm: diff_pair.width_mm,
        clearance_mm,
        via_size_mm,
        via_drill_mm,
        allowed_layers: &allowed,
        start: p0,
        start_layers: &allowed,
        start_forced_dir: None,
        goal: p1,
        goal_layers: &allowed,
        goal_forced_dir: None,
        start_incident_neighbors: BTreeMap::new(),
        goal_incident_neighbors: BTreeMap::new(),
        same_net_tracks: &[],
    };
    let path_p =
        octilinear_astar(board, &req_p, hard.tracks, hard.vias, None).ok_or_else(|| {
            RouteError::Unroutable {
                net: diff_pair.pos_net.clone(),
                stage: RoutingStage::Stage2,
                reason: format!(
                    "diff pair `{}` positive leg unroutable on {:?}",
                    diff_pair.name, diff_pair.layer
                ),
            }
        })?;

    let mut tracks_with_p = hard.tracks.to_vec();
    for seg in &path_p.segments {
        tracks_with_p.push(CommittedTrack::new(
            seg.clone(),
            diff_pair.gap_mm.max(clearance_mm),
        ));
    }

    let req_n = AStarRequest {
        net: &diff_pair.neg_net,
        width_mm: diff_pair.width_mm,
        clearance_mm: diff_pair.gap_mm.max(clearance_mm),
        via_size_mm,
        via_drill_mm,
        allowed_layers: &allowed,
        start: n0,
        start_layers: &allowed,
        start_forced_dir: None,
        goal: n1,
        goal_layers: &allowed,
        goal_forced_dir: None,
        start_incident_neighbors: BTreeMap::new(),
        goal_incident_neighbors: BTreeMap::new(),
        same_net_tracks: &[],
    };
    let path_n =
        octilinear_astar(board, &req_n, &tracks_with_p, hard.vias, None).ok_or_else(|| {
            RouteError::Unroutable {
                net: diff_pair.neg_net.clone(),
                stage: RoutingStage::Stage2,
                reason: format!(
                    "diff pair `{}` negative leg unroutable on {:?}",
                    diff_pair.name, diff_pair.layer
                ),
            }
        })?;

    Ok((
        segments_to_polyline(&path_p.segments),
        segments_to_polyline(&path_n.segments),
    ))
}

/// Reconstructs an ordered point polyline from sequential contiguous same-layer track segments.
#[must_use]
pub fn segments_to_polyline(segments: &[TrackSegment]) -> Vec<PointMm> {
    if segments.is_empty() {
        return Vec::new();
    }
    let mut pts = Vec::with_capacity(segments.len() + 1);
    pts.push(segments[0].start);
    for seg in segments {
        pts.push(seg.end);
    }
    simplify_collinear_polyline(&pts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parallel_miter_offset_preserves_135_degree_corners_and_exact_spacing() {
        let center = vec![
            PointMm::new(10.0, 10.0),
            PointMm::new(15.0, 10.0),
            PointMm::new(18.0, 13.0),
            PointMm::new(25.0, 13.0),
        ];
        let half_offset = (0.24 + 0.15) * 0.5;
        let pos = offset_octilinear_polyline(&center, half_offset);
        let neg = offset_octilinear_polyline(&center, -half_offset);
        assert!(pos.is_some() && neg.is_some());
        if let (Some(p), Some(n)) = (pos, neg) {
            assert!(polyline_min_angle_deg(&p).is_some_and(|a| (a - 135.0).abs() <= 1e-2));
            assert!(polyline_min_angle_deg(&n).is_some_and(|a| (a - 135.0).abs() <= 1e-2));
            let sep = segment_to_segment_distance_mm(p[1], p[2], n[1], n[2]);
            assert!(
                (sep - 0.39).abs() <= 1e-3,
                "expected 0.39 mm pitch, got {sep}"
            );
        }
    }
}

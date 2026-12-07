//! Deterministic 2D millimeter geometry helpers for octilinear PCB routing (`RULE-027`).

use std::f64::consts::FRAC_PI_2;

use owo_cad_core::ir::{CopperLayer, PadDef, PadKind};
use owo_cad_core::units::{
    PointMm, RectMm, interior_angle_deg, point_in_polygon, point_to_segment_distance_mm,
    polygons_overlap, segment_intersects_polygon, segments_intersect,
};

/// Geometric tolerance in millimeters for coincident vertices and zero-length guards.
pub const COINCIDENT_EPS_MM: f64 = 1e-4;
/// Minimum allowed interior bend angle in degrees (`135 deg` minus floating-point tolerance).
pub const MIN_VALID_BEND_ANGLE_DEG: f64 = 135.0 - 1e-2;
/// Maximum angular deviation in degrees from `180 deg` for merging consecutive collinear segments.
pub const COLLINEAR_MERGE_TOL_DEG: f64 = 0.005;
/// Scale factor for rounding millimeter coordinates to `0.1 um` (4 decimal places).
pub const COORD_ROUND_SCALE: f64 = 10_000.0;
/// Scale factor for rounding lockfile scalar metrics to 6 decimal places.
pub const METRIC_ROUND_SCALE: f64 = 1_000_000.0;
/// Minimum width or height in millimeters for a clipped copper pour sub-rectangle.
pub const MIN_CLIPPED_ZONE_DIM_MM: f64 = 0.50;
/// Number of chord segments used to approximate each 90-degree rounded board corner.
const CORNER_ARC_SUBDIVISIONS: usize = 4;
/// Minimum overlap in millimeters along interior seams of decomposed multi-rect zones so KiCad merges them cleanly.
const ZONE_SEAM_OVERLAP_MM: f64 = 0.20;

/// Transforms a footprint-local point into KiCad Y-down board coordinates (CCW positive angle, BackCu Y-mirror).
#[must_use]
pub fn transform_pcb_point(
    fp_origin: PointMm,
    fp_angle_deg: f64,
    on_back: bool,
    local: PointMm,
) -> PointMm {
    let lx = local.x;
    let ly = if on_back { -local.y } else { local.y };
    let rad = fp_angle_deg.to_radians();
    let cos = rad.cos();
    let sin = rad.sin();
    // KiCad PCB coordinates are Y-down with CCW positive rotation: (x*cos + y*sin, -x*sin + y*cos).
    PointMm::new(
        fp_origin.x + lx * cos + ly * sin,
        fp_origin.y - lx * sin + ly * cos,
    )
}

/// Builds the 4-corner board-space copper polygon for a pad placed on a component.
#[must_use]
pub fn pad_world_polygon(
    fp_origin: PointMm,
    fp_angle_deg: f64,
    on_back: bool,
    pad: &PadDef,
) -> Vec<PointMm> {
    let center = transform_pcb_point(fp_origin, fp_angle_deg, on_back, pad.at);
    let total_angle = fp_angle_deg + pad.angle_deg;
    let hx = pad.size_x_mm * 0.5;
    let hy = pad.size_y_mm * 0.5;
    let corners = [
        PointMm::new(-hx, -hy),
        PointMm::new(hx, -hy),
        PointMm::new(hx, hy),
        PointMm::new(-hx, hy),
    ];
    corners
        .into_iter()
        .map(|corner| transform_pcb_point(center, total_angle, false, corner))
        .collect()
}

/// Transforms a local courtyard rectangle into its board-space 4-vertex polygon.
#[must_use]
pub fn courtyard_world_polygon(
    fp_origin: PointMm,
    fp_angle_deg: f64,
    on_back: bool,
    courtyard: RectMm,
) -> Vec<PointMm> {
    courtyard
        .to_polygon()
        .into_iter()
        .map(|pt| transform_pcb_point(fp_origin, fp_angle_deg, on_back, pt))
        .collect()
}

/// Generates a closed board outline polygon for `width_mm x height_mm` with optional rounded corners.
#[must_use]
pub fn rounded_rect_polygon(width_mm: f64, height_mm: f64, corner_radius_mm: f64) -> Vec<PointMm> {
    if corner_radius_mm <= 1e-6 {
        return RectMm::new(0.0, 0.0, width_mm, height_mm).to_polygon();
    }
    let r = corner_radius_mm;
    let corners = [
        (PointMm::new(r, r), std::f64::consts::PI),
        (PointMm::new(width_mm - r, r), 1.5 * std::f64::consts::PI),
        (PointMm::new(width_mm - r, height_mm - r), 0.0),
        (PointMm::new(r, height_mm - r), FRAC_PI_2),
    ];
    let mut pts = Vec::with_capacity(corners.len() * (CORNER_ARC_SUBDIVISIONS + 1));
    for (center, start_angle) in corners {
        for step in 0..=CORNER_ARC_SUBDIVISIONS {
            let frac = (step as f64) / (CORNER_ARC_SUBDIVISIONS as f64);
            let angle = start_angle + frac * FRAC_PI_2;
            pts.push(PointMm::new(
                round_coord_mm(center.x + r * angle.cos()),
                round_coord_mm(center.y + r * angle.sin()),
            ));
        }
    }
    pts
}

/// Rounds `value` to the decimal precision given by `scale` and normalizes `-0.0` to `+0.0`.
#[must_use]
pub fn round_scaled(value: f64, scale: f64) -> f64 {
    let rounded = (value * scale).round() / scale;
    if rounded == 0.0 { 0.0 } else { rounded }
}

/// Rounds a millimeter coordinate to 4 decimal places (`0.1 um`) to eliminate floating-point drift.
#[must_use]
pub fn round_coord_mm(value: f64) -> f64 {
    round_scaled(value, COORD_ROUND_SCALE)
}

/// Rounds a scalar metric to 6 decimal places so JSON serialization round-trips bit-identically.
#[must_use]
pub fn round_metric_6(value: f64) -> f64 {
    round_scaled(value, METRIC_ROUND_SCALE)
}

/// Rounds both coordinates of `point` to 4 decimal places (`0.1 um`).
#[must_use]
pub fn round_point_mm(point: PointMm) -> PointMm {
    PointMm::new(round_coord_mm(point.x), round_coord_mm(point.y))
}

/// Computes the exact shortest Euclidean distance in millimeters between closed segments `a..b` and `c..d`.
#[must_use]
pub fn segment_to_segment_distance_mm(a: PointMm, b: PointMm, c: PointMm, d: PointMm) -> f64 {
    if segments_intersect(a, b, c, d) {
        return 0.0;
    }
    point_to_segment_distance_mm(a, c, d)
        .min(point_to_segment_distance_mm(b, c, d))
        .min(point_to_segment_distance_mm(c, a, b))
        .min(point_to_segment_distance_mm(d, a, b))
}

/// Computes the shortest Euclidean distance in millimeters from `point` to a closed polygon (`0` if inside).
#[must_use]
pub fn point_to_polygon_distance_mm(point: PointMm, polygon: &[PointMm]) -> f64 {
    if polygon.len() < 3 {
        return f64::INFINITY;
    }
    if point_in_polygon(point, polygon) {
        return 0.0;
    }
    point_to_polygon_boundary_distance_mm(point, polygon)
}

/// Computes the shortest Euclidean distance in millimeters from `point` to the boundary edges of `polygon`.
#[must_use]
pub fn point_to_polygon_boundary_distance_mm(point: PointMm, polygon: &[PointMm]) -> f64 {
    if polygon.len() < 2 {
        return f64::INFINITY;
    }
    let mut best = f64::INFINITY;
    for idx in 0..polygon.len() {
        let a = polygon[idx];
        let b = polygon[(idx + 1) % polygon.len()];
        let dist = point_to_segment_distance_mm(point, a, b);
        if dist < best {
            best = dist;
        }
    }
    best
}

/// Computes the shortest Euclidean distance in millimeters from segment `a..b` to closed `polygon` (`0` if intersecting).
#[must_use]
pub fn segment_to_polygon_distance_mm(a: PointMm, b: PointMm, polygon: &[PointMm]) -> f64 {
    if polygon.len() < 3 {
        return f64::INFINITY;
    }
    if segment_intersects_polygon(a, b, polygon) {
        return 0.0;
    }
    segment_to_polygon_boundary_distance_mm(a, b, polygon)
}

/// Computes the shortest Euclidean distance in millimeters from segment `a..b` to the boundary edges of `polygon`.
#[must_use]
pub fn segment_to_polygon_boundary_distance_mm(a: PointMm, b: PointMm, polygon: &[PointMm]) -> f64 {
    if polygon.len() < 2 {
        return f64::INFINITY;
    }
    let mut best = f64::INFINITY;
    for idx in 0..polygon.len() {
        let p1 = polygon[idx];
        let p2 = polygon[(idx + 1) % polygon.len()];
        let dist = segment_to_segment_distance_mm(a, b, p1, p2);
        if dist < best {
            best = dist;
        }
    }
    best
}

/// Returns the axis-aligned bounding box of a non-empty polygon.
#[must_use]
pub fn polygon_bounds(polygon: &[PointMm]) -> Option<RectMm> {
    let first = *polygon.first()?;
    let mut x_min = first.x;
    let mut y_min = first.y;
    let mut x_max = first.x;
    let mut y_max = first.y;
    for pt in &polygon[1..] {
        x_min = x_min.min(pt.x);
        y_min = y_min.min(pt.y);
        x_max = x_max.max(pt.x);
        y_max = y_max.max(pt.y);
    }
    Some(RectMm::new(x_min, y_min, x_max, y_max))
}

/// Returns `true` if `rect_a` and `rect_b` overlap strictly in interior area (touching edges alone return `false`).
#[must_use]
pub fn rects_strictly_overlap(a: RectMm, b: RectMm) -> bool {
    a.x_min < b.x_max - 1e-6
        && a.x_max > b.x_min + 1e-6
        && a.y_min < b.y_max - 1e-6
        && a.y_max > b.y_min + 1e-6
}

/// Expands `rect` outward on all four sides by `margin_mm`.
#[must_use]
pub fn expand_rect(rect: RectMm, margin_mm: f64) -> RectMm {
    RectMm::new(
        rect.x_min - margin_mm,
        rect.y_min - margin_mm,
        rect.x_max + margin_mm,
        rect.y_max + margin_mm,
    )
}

/// Intersects two rectangles only when the overlap spans at least `min_dim_mm` along both axes.
#[must_use]
pub fn intersect_rects_checked(a: RectMm, b: RectMm, min_dim_mm: f64) -> Option<RectMm> {
    let x_lo = a.x_min.max(b.x_min);
    let y_lo = a.y_min.max(b.y_min);
    let x_hi = a.x_max.min(b.x_max);
    let y_hi = a.y_max.min(b.y_max);
    if x_hi > x_lo + min_dim_mm && y_hi > y_lo + min_dim_mm {
        Some(RectMm::new(x_lo, y_lo, x_hi, y_hi))
    } else {
        None
    }
}

/// Clips an axis-aligned copper zone rectangle so that NO output polygon overlaps any keepout polygon.
#[must_use]
pub fn clip_zone_rect_against_keepouts(
    zone_rect: RectMm,
    keepout_polygons: &[Vec<PointMm>],
    margin_mm: f64,
) -> Vec<Vec<PointMm>> {
    let expanded_keepouts: Vec<RectMm> = keepout_polygons
        .iter()
        .filter_map(|poly| polygon_bounds(poly).map(|b| expand_rect(b, margin_mm)))
        .filter(|kr| rects_strictly_overlap(zone_rect, *kr))
        .collect();

    if expanded_keepouts.is_empty() {
        return vec![zone_rect.to_polygon()];
    }

    if expanded_keepouts.len() == 1
        && let Some(notched) = try_single_edge_notch_polygon(zone_rect, expanded_keepouts[0])
        && keepout_polygons
            .iter()
            .all(|kp| !polygons_overlap(&notched, kp))
    {
        return vec![notched];
    }

    let mut rects = vec![zone_rect];
    for cut in &expanded_keepouts {
        let mut next = Vec::with_capacity(rects.len() * 2);
        for r in rects {
            if !rects_strictly_overlap(r, *cut) {
                next.push(r);
                continue;
            }
            let cx1 = r.x_min.max(cut.x_min);
            let cx2 = r.x_max.min(cut.x_max);
            if cut.x_min > r.x_min + MIN_CLIPPED_ZONE_DIM_MM {
                next.push(RectMm::new(r.x_min, r.y_min, cut.x_min, r.y_max));
            }
            if r.x_max > cut.x_max + MIN_CLIPPED_ZONE_DIM_MM {
                next.push(RectMm::new(cut.x_max, r.y_min, r.x_max, r.y_max));
            }
            if cut.y_min > r.y_min + MIN_CLIPPED_ZONE_DIM_MM && cx2 > cx1 + COINCIDENT_EPS_MM {
                let left_ext = (cx1 - ZONE_SEAM_OVERLAP_MM).max(r.x_min);
                let right_ext = (cx2 + ZONE_SEAM_OVERLAP_MM).min(r.x_max);
                next.push(RectMm::new(left_ext, r.y_min, right_ext, cut.y_min));
            }
            if r.y_max > cut.y_max + MIN_CLIPPED_ZONE_DIM_MM && cx2 > cx1 + COINCIDENT_EPS_MM {
                let left_ext = (cx1 - ZONE_SEAM_OVERLAP_MM).max(r.x_min);
                let right_ext = (cx2 + ZONE_SEAM_OVERLAP_MM).min(r.x_max);
                next.push(RectMm::new(left_ext, cut.y_max, right_ext, r.y_max));
            }
        }
        rects = next;
    }

    rects
        .into_iter()
        .map(RectMm::to_polygon)
        .filter(|poly| {
            keepout_polygons
                .iter()
                .all(|kp| !polygons_overlap(poly, kp))
        })
        .collect()
}

/// Builds a single 8-vertex concave C-shaped polygon when a keepout touches one side of `z`.
fn try_single_edge_notch_polygon(z: RectMm, k: RectMm) -> Option<Vec<PointMm>> {
    if k.x_min <= z.x_min
        && k.x_max < z.x_max - MIN_CLIPPED_ZONE_DIM_MM
        && k.y_min > z.y_min + MIN_CLIPPED_ZONE_DIM_MM
        && k.y_max < z.y_max - MIN_CLIPPED_ZONE_DIM_MM
    {
        return Some(vec![
            PointMm::new(z.x_min, z.y_min),
            PointMm::new(z.x_max, z.y_min),
            PointMm::new(z.x_max, z.y_max),
            PointMm::new(z.x_min, z.y_max),
            PointMm::new(z.x_min, k.y_max),
            PointMm::new(k.x_max, k.y_max),
            PointMm::new(k.x_max, k.y_min),
            PointMm::new(z.x_min, k.y_min),
        ]);
    }
    if k.x_max >= z.x_max
        && k.x_min > z.x_min + MIN_CLIPPED_ZONE_DIM_MM
        && k.y_min > z.y_min + MIN_CLIPPED_ZONE_DIM_MM
        && k.y_max < z.y_max - MIN_CLIPPED_ZONE_DIM_MM
    {
        return Some(vec![
            PointMm::new(z.x_min, z.y_min),
            PointMm::new(z.x_max, z.y_min),
            PointMm::new(z.x_max, k.y_min),
            PointMm::new(k.x_min, k.y_min),
            PointMm::new(k.x_min, k.y_max),
            PointMm::new(z.x_max, k.y_max),
            PointMm::new(z.x_max, z.y_max),
            PointMm::new(z.x_min, z.y_max),
        ]);
    }
    None
}

/// Checks whether a pad touches the given copper layer given its component mounting layer.
#[must_use]
pub fn pad_occupies_copper_layer(
    pad_kind: PadKind,
    pad_layers: &[String],
    comp_layer: CopperLayer,
    query_layer: CopperLayer,
) -> bool {
    if matches!(pad_kind, PadKind::ThruHole | PadKind::NpThruHole) {
        return true;
    }
    if pad_layers.is_empty() {
        return comp_layer == query_layer;
    }
    let on_back = comp_layer == CopperLayer::BackCu;
    pad_layers
        .iter()
        .any(|layer_name| match layer_name.as_str() {
            "*.Cu" => true,
            "F&B.Cu" => matches!(query_layer, CopperLayer::FrontCu | CopperLayer::BackCu),
            "F.Cu" => {
                if on_back {
                    query_layer == CopperLayer::BackCu
                } else {
                    query_layer == CopperLayer::FrontCu
                }
            }
            "B.Cu" => {
                if on_back {
                    query_layer == CopperLayer::FrontCu
                } else {
                    query_layer == CopperLayer::BackCu
                }
            }
            other => CopperLayer::from_kicad_name(other) == Some(query_layer),
        })
}

/// Computes the minimum interior angle in degrees across consecutive segments of a polyline.
#[must_use]
pub fn polyline_min_angle_deg(points: &[PointMm]) -> Option<f64> {
    if points.len() < 3 {
        return None;
    }
    let mut best: Option<f64> = None;
    for win in points.windows(3) {
        if let Some(angle) = interior_angle_deg(win[1], win[0], win[2]) {
            best = Some(match best {
                Some(prev) => prev.min(angle),
                None => angle,
            });
        }
    }
    best
}

/// Merges consecutive collinear points in an ordered polyline and drops zero-length hops.
#[must_use]
pub fn simplify_collinear_polyline(points: &[PointMm]) -> Vec<PointMm> {
    let mut deduped: Vec<PointMm> = Vec::with_capacity(points.len());
    for &raw in points {
        let pt = round_point_mm(raw);
        if deduped
            .last()
            .is_some_and(|prev| prev.approx_eq(pt, COINCIDENT_EPS_MM))
        {
            continue;
        }
        deduped.push(pt);
    }
    if deduped.len() <= 2 {
        return deduped;
    }

    let mut out: Vec<PointMm> = Vec::with_capacity(deduped.len());
    out.push(deduped[0]);
    for idx in 1..(deduped.len() - 1) {
        let prev = *out.last().unwrap_or(&deduped[0]);
        let curr = deduped[idx];
        let next = deduped[idx + 1];
        if let Some(angle) = interior_angle_deg(curr, prev, next)
            && (180.0 - angle).abs() <= COLLINEAR_MERGE_TOL_DEG
        {
            continue;
        }
        out.push(curr);
    }
    if let Some(&last) = deduped.last()
        && !out
            .last()
            .is_some_and(|prev| prev.approx_eq(last, COINCIDENT_EPS_MM))
    {
        out.push(last);
    }
    out
}

/// Computes the total Euclidean length in millimeters of a polyline.
#[must_use]
pub fn polyline_length_mm(points: &[PointMm]) -> f64 {
    points.windows(2).map(|w| w[0].distance_to(w[1])).sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_left_keepout_produces_clean_non_overlapping_c_polygon() {
        let zone = RectMm::new(0.5, 0.5, 50.0, 36.0);
        let keepout = RectMm::new(0.0, 8.0, 9.5, 28.0).to_polygon();
        let clipped = clip_zone_rect_against_keepouts(zone, std::slice::from_ref(&keepout), 0.25);
        assert_eq!(clipped.len(), 1);
        assert_eq!(clipped[0].len(), 8);
        assert!(!polygons_overlap(&clipped[0], &keepout));
    }

    #[test]
    fn interior_keepout_decomposes_into_four_non_overlapping_regions() {
        let zone = RectMm::new(1.0, 1.0, 39.0, 29.0);
        let keepout = RectMm::new(16.0, 8.0, 24.0, 22.0).to_polygon();
        let clipped = clip_zone_rect_against_keepouts(zone, std::slice::from_ref(&keepout), 0.25);
        assert_eq!(clipped.len(), 4);
        for poly in &clipped {
            assert!(!polygons_overlap(poly, &keepout));
        }
    }

    #[test]
    fn simplify_collinear_merges_straight_hops_and_preserves_135_corners() {
        let raw = vec![
            PointMm::new(0.0, 0.0),
            PointMm::new(1.0, 0.0),
            PointMm::new(2.0, 0.0),
            PointMm::new(3.0, 1.0),
            PointMm::new(4.0, 2.0),
        ];
        let simplified = simplify_collinear_polyline(&raw);
        assert_eq!(
            simplified,
            vec![
                PointMm::new(0.0, 0.0),
                PointMm::new(2.0, 0.0),
                PointMm::new(4.0, 2.0),
            ]
        );
        let min_ang = polyline_min_angle_deg(&simplified);
        assert!(min_ang.is_some_and(|a| (a - 135.0).abs() <= 1e-4));
    }
}

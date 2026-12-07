//! Millimeter geometry primitives and engineering passive value parsers.

use serde::{Deserialize, Serialize};

/// Tolerance in millimeters for geometric contact and boundary membership checks.
const GEOMETRY_EPSILON_MM: f64 = 1e-6;

/// Two-dimensional point in millimeters (KiCad board/schematic coordinates).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct PointMm {
    /// Horizontal coordinate in millimeters.
    pub x: f64,
    /// Vertical coordinate in millimeters.
    pub y: f64,
}

impl PointMm {
    /// Creates a new 2D millimeter point.
    #[must_use]
    pub const fn new(x: f64, y: f64) -> Self {
        Self { x, y }
    }

    /// Computes Euclidean distance in millimeters to `other`.
    #[must_use]
    pub fn distance_to(self, other: Self) -> f64 {
        let dx = self.x - other.x;
        let dy = self.y - other.y;
        dx.hypot(dy)
    }

    /// Returns `true` if `self` and `other` coincide within `tolerance_mm`.
    #[must_use]
    pub fn approx_eq(self, other: Self, tolerance_mm: f64) -> bool {
        self.distance_to(other) <= tolerance_mm
    }
}

/// Axis-aligned bounding rectangle in millimeters.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct RectMm {
    /// Minimum X bound in millimeters.
    pub x_min: f64,
    /// Minimum Y bound in millimeters.
    pub y_min: f64,
    /// Maximum X bound in millimeters.
    pub x_max: f64,
    /// Maximum Y bound in millimeters.
    pub y_max: f64,
}

impl RectMm {
    /// Creates a normalized bounding rectangle from two opposite corners.
    #[must_use]
    pub fn new(x1: f64, y1: f64, x2: f64, y2: f64) -> Self {
        Self {
            x_min: x1.min(x2),
            y_min: y1.min(y2),
            x_max: x1.max(x2),
            y_max: y1.max(y2),
        }
    }

    /// Returns the four polygon vertices in counter-clockwise order.
    #[must_use]
    pub fn to_polygon(self) -> Vec<PointMm> {
        vec![
            PointMm::new(self.x_min, self.y_min),
            PointMm::new(self.x_max, self.y_min),
            PointMm::new(self.x_max, self.y_max),
            PointMm::new(self.x_min, self.y_max),
        ]
    }
}

/// Parses an engineering token with an embedded multiplier letter (for example `4K9`, `27R4`, `4UF7`, `100NF`).
fn parse_engineering_token(
    token: &str,
    units: &[(&str, f64)],
    case_sensitive: bool,
) -> Option<f64> {
    let normalized = token
        .trim()
        .replace(['Ω', 'ω'], "R")
        .replace(['µ', 'μ'], "u");
    let cleaned = if case_sensitive {
        normalized
    } else {
        normalized.to_ascii_uppercase()
    };

    for &(suffix, scale) in units {
        if let Some(pos) = cleaned.find(suffix) {
            let integer_part = &cleaned[..pos];
            let frac_part = &cleaned[pos + suffix.len()..];
            if integer_part.is_empty()
                || !integer_part
                    .chars()
                    .all(|ch| ch.is_ascii_digit() || ch == '.')
            {
                continue;
            }
            let parsed = if frac_part.is_empty() {
                integer_part.parse::<f64>().ok()
            } else if !integer_part.contains('.') && frac_part.chars().all(|ch| ch.is_ascii_digit())
            {
                format!("{integer_part}.{frac_part}").parse::<f64>().ok()
            } else {
                None
            };
            if let Some(value) = parsed.filter(|v| v.is_finite() && *v >= 0.0) {
                return Some(value * scale);
            }
        }
    }
    None
}

/// Parses an engineering specification by checking the whole string, then underscore/delimiter-separated tokens in reverse.
fn parse_engineering_spec(spec: &str, units: &[(&str, f64)], case_sensitive: bool) -> Option<f64> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(value) = parse_engineering_token(trimmed, units, case_sensitive) {
        return Some(value);
    }
    for part in trimmed.split(['_', ' ', '/', '-']).rev() {
        if let Some(value) = parse_engineering_token(part, units, case_sensitive) {
            return Some(value);
        }
    }
    None
}

/// Parses resistance in ohms from an OwO deviceset name or engineering value string.
#[must_use]
pub fn parse_resistance_ohms(spec: &str) -> Option<f64> {
    const MILLIOHM_UNITS: &[(&str, f64)] = &[("mohm", 1e-3), ("mOhm", 1e-3), ("mR", 1e-3)];
    const OHM_UNITS: &[(&str, f64)] = &[
        ("MOHM", 1_000_000.0),
        ("KOHM", 1_000.0),
        ("MR", 1_000_000.0),
        ("KR", 1_000.0),
        ("OHM", 1.0),
        ("M", 1_000_000.0),
        ("K", 1_000.0),
        ("R", 1.0),
    ];

    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return None;
    }
    // Check lowercase milliohm tokens before case-folding so `100mΩ` is 0.1 Ω, never 100 MΩ.
    if let Some(value) = parse_engineering_spec(trimmed, MILLIOHM_UNITS, true) {
        return Some(value);
    }
    if let Some(value) = parse_engineering_spec(trimmed, OHM_UNITS, false) {
        return Some(value);
    }
    if trimmed.chars().all(|ch| ch.is_ascii_digit() || ch == '.') {
        return trimmed
            .parse::<f64>()
            .ok()
            .filter(|v| v.is_finite() && *v >= 0.0);
    }
    None
}

/// Parses capacitance in microfarads (`uF`) from an OwO deviceset name or engineering value string.
#[must_use]
pub fn parse_capacitance_uf(spec: &str) -> Option<f64> {
    const CAP_UNITS_TO_UF: &[(&str, f64)] = &[
        ("UF", 1.0),
        ("NF", 1e-3),
        ("PF", 1e-6),
        ("MF", 1_000.0),
        ("U", 1.0),
        ("N", 1e-3),
        ("P", 1e-6),
    ];

    parse_engineering_spec(spec, CAP_UNITS_TO_UF, false)
}

/// Parses inductance in microhenries (`uH`) from an OwO deviceset name or engineering value string.
#[must_use]
pub fn parse_inductance_uh(spec: &str) -> Option<f64> {
    const IND_UNITS_TO_UH: &[(&str, f64)] =
        &[("UH", 1.0), ("NH", 1e-3), ("MH", 1_000.0), ("R", 1.0)];

    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return None;
    }

    if let Some(value) = parse_engineering_token(trimmed, IND_UNITS_TO_UH, false) {
        return Some(value);
    }

    for part in trimmed.split(['_', ' ', '/', '-']) {
        // Handle TDK-style tokens like `3R3M` (3.3 uH +/-20%) by stripping a trailing tolerance letter.
        let stripped = part.trim_end_matches(['M', 'K', 'J', 'm', 'k', 'j']);
        if stripped != part
            && stripped.contains(['R', 'r'])
            && let Some(value) = parse_engineering_token(stripped, &[("R", 1.0)], false)
        {
            return Some(value);
        }
        if let Some(value) =
            parse_engineering_token(part, &[("UH", 1.0), ("NH", 1e-3), ("MH", 1_000.0)], false)
        {
            return Some(value);
        }
    }

    None
}

/// Computes the interior angle in degrees (`0.0..=180.0`) formed at `vertex` by rays toward `point_a` and `point_b`.
#[must_use]
pub fn interior_angle_deg(vertex: PointMm, point_a: PointMm, point_b: PointMm) -> Option<f64> {
    let ax = point_a.x - vertex.x;
    let ay = point_a.y - vertex.y;
    let bx = point_b.x - vertex.x;
    let by = point_b.y - vertex.y;

    let len_a = ax.hypot(ay);
    let len_b = bx.hypot(by);
    if !len_a.is_finite() || !len_b.is_finite() || len_a <= 1e-9 || len_b <= 1e-9 {
        return None;
    }

    let cos_theta = ((ax * bx + ay * by) / (len_a * len_b)).clamp(-1.0, 1.0);
    Some(cos_theta.acos().to_degrees())
}

/// Computes shortest distance in millimeters from `point` to closed segment `a..b`.
#[must_use]
pub fn point_to_segment_distance_mm(point: PointMm, a: PointMm, b: PointMm) -> f64 {
    let vx = b.x - a.x;
    let vy = b.y - a.y;
    let len_sq = vx * vx + vy * vy;
    if len_sq <= 1e-18 {
        return point.distance_to(a);
    }
    let t = (((point.x - a.x) * vx + (point.y - a.y) * vy) / len_sq).clamp(0.0, 1.0);
    let proj = PointMm::new(a.x + t * vx, a.y + t * vy);
    point.distance_to(proj)
}

/// Returns the 2D cross product orientation `(q - p) x (r - p)`.
fn orient2d(p: PointMm, q: PointMm, r: PointMm) -> f64 {
    (q.x - p.x) * (r.y - p.y) - (q.y - p.y) * (r.x - p.x)
}

/// Computes the strict interior intersection point of two non-parallel segments `a..b` and `c..d`, if any.
#[must_use]
pub fn segment_strict_intersection(
    a: PointMm,
    b: PointMm,
    c: PointMm,
    d: PointMm,
) -> Option<PointMm> {
    let r_x = b.x - a.x;
    let r_y = b.y - a.y;
    let s_x = d.x - c.x;
    let s_y = d.y - c.y;
    let denom = r_x * s_y - r_y * s_x;
    if denom.abs() <= 1e-12 {
        return None;
    }
    let qp_x = c.x - a.x;
    let qp_y = c.y - a.y;
    let t = (qp_x * s_y - qp_y * s_x) / denom;
    let u = (qp_x * r_y - qp_y * r_x) / denom;
    let margin = 1e-5;
    if t > margin && t < 1.0 - margin && u > margin && u < 1.0 - margin {
        Some(PointMm::new(a.x + t * r_x, a.y + t * r_y))
    } else {
        None
    }
}

/// Returns `true` if closed 2D segments `a..b` and `c..d` intersect or touch within geometric epsilon.
#[must_use]
pub fn segments_intersect(a: PointMm, b: PointMm, c: PointMm, d: PointMm) -> bool {
    if point_to_segment_distance_mm(a, c, d) <= GEOMETRY_EPSILON_MM
        || point_to_segment_distance_mm(b, c, d) <= GEOMETRY_EPSILON_MM
        || point_to_segment_distance_mm(c, a, b) <= GEOMETRY_EPSILON_MM
        || point_to_segment_distance_mm(d, a, b) <= GEOMETRY_EPSILON_MM
    {
        return true;
    }

    let o1 = orient2d(a, b, c);
    let o2 = orient2d(a, b, d);
    let o3 = orient2d(c, d, a);
    let o4 = orient2d(c, d, b);

    (o1 * o2 < 0.0) && (o3 * o4 < 0.0)
}

/// Shared ray-casting point-in-polygon implementation with configurable boundary inclusion (`RULE-027`).
#[must_use]
fn point_in_polygon_impl(point: PointMm, polygon: &[PointMm], include_boundary: bool) -> bool {
    if polygon.len() < 3 {
        return false;
    }

    let mut inside = false;
    let count = polygon.len();
    for idx in 0..count {
        let v1 = polygon[idx];
        let v2 = polygon[(idx + 1) % count];
        if point_to_segment_distance_mm(point, v1, v2) <= GEOMETRY_EPSILON_MM {
            return include_boundary;
        }
        let crosses_y = (v1.y > point.y) != (v2.y > point.y);
        if crosses_y {
            let x_intersect = v1.x + (point.y - v1.y) * (v2.x - v1.x) / (v2.y - v1.y);
            if point.x < x_intersect {
                inside = !inside;
            }
        }
    }
    inside
}

/// Returns `true` if `point` lies inside or on the boundary of `polygon`.
#[must_use]
pub fn point_in_polygon(point: PointMm, polygon: &[PointMm]) -> bool {
    point_in_polygon_impl(point, polygon, true)
}

/// Returns `true` if closed segment `a..b` intersects or lies inside `polygon`.
#[must_use]
pub fn segment_intersects_polygon(a: PointMm, b: PointMm, polygon: &[PointMm]) -> bool {
    if polygon.len() < 3 {
        return false;
    }
    let midpoint = PointMm::new((a.x + b.x) * 0.5, (a.y + b.y) * 0.5);
    if point_in_polygon(a, polygon)
        || point_in_polygon(b, polygon)
        || point_in_polygon(midpoint, polygon)
    {
        return true;
    }

    let count = polygon.len();
    for idx in 0..count {
        let v1 = polygon[idx];
        let v2 = polygon[(idx + 1) % count];
        if segments_intersect(a, b, v1, v2) {
            return true;
        }
    }
    false
}

/// Returns `true` if `point` lies strictly inside `polygon` (excluding boundary within epsilon).
#[must_use]
pub fn point_strictly_in_polygon(point: PointMm, polygon: &[PointMm]) -> bool {
    point_in_polygon_impl(point, polygon, false)
}

/// Finds a deterministic point strictly inside a non-degenerate simple polygon (convex or non-convex).
#[must_use]
fn polygon_interior_point(polygon: &[PointMm]) -> Option<PointMm> {
    if polygon.len() < 3 {
        return None;
    }
    let mut min_x = f64::INFINITY;
    let mut max_x = f64::NEG_INFINITY;
    let mut min_y = f64::INFINITY;
    let mut max_y = f64::NEG_INFINITY;
    let mut sum_x = 0.0;
    let mut sum_y = 0.0;
    for pt in polygon {
        min_x = min_x.min(pt.x);
        max_x = max_x.max(pt.x);
        min_y = min_y.min(pt.y);
        max_y = max_y.max(pt.y);
        sum_x += pt.x;
        sum_y += pt.y;
    }
    let n = polygon.len() as f64;
    let quick_candidates = [
        PointMm::new((min_x + max_x) * 0.5, (min_y + max_y) * 0.5),
        PointMm::new(sum_x / n, sum_y / n),
    ];
    for cand in quick_candidates {
        if point_strictly_in_polygon(cand, polygon) {
            return Some(cand);
        }
    }

    // Fallback for concave polygons: test ear-triangle centroids and slight inward edge-normal offsets.
    let count = polygon.len();
    for i in 0..count {
        let a = polygon[i];
        let b = polygon[(i + 1) % count];
        let c = polygon[(i + 2) % count];
        let tri_centroid = PointMm::new((a.x + b.x + c.x) / 3.0, (a.y + b.y + c.y) / 3.0);
        if point_strictly_in_polygon(tri_centroid, polygon) {
            return Some(tri_centroid);
        }
        let dx = b.x - a.x;
        let dy = b.y - a.y;
        let len = dx.hypot(dy);
        if len > GEOMETRY_EPSILON_MM {
            let mid = PointMm::new((a.x + b.x) * 0.5, (a.y + b.y) * 0.5);
            let nx = -dy / len;
            let ny = dx / len;
            for scale in [1e-3, 1e-4, 1e-5] {
                let step = (len * scale).max(GEOMETRY_EPSILON_MM * 10.0);
                for sign in [1.0, -1.0] {
                    let probe = PointMm::new(mid.x + sign * nx * step, mid.y + sign * ny * step);
                    if point_strictly_in_polygon(probe, polygon) {
                        return Some(probe);
                    }
                }
            }
        }
    }
    None
}

/// Returns `true` if two simple polygons have strictly overlapping interior area (ignoring shared boundary touch).
#[must_use]
pub fn polygons_strictly_overlap(poly_a: &[PointMm], poly_b: &[PointMm]) -> bool {
    if poly_a.len() < 3 || poly_b.len() < 3 {
        return false;
    }
    if poly_a
        .iter()
        .any(|&pt| point_strictly_in_polygon(pt, poly_b))
        || poly_b
            .iter()
            .any(|&pt| point_strictly_in_polygon(pt, poly_a))
    {
        return true;
    }
    if polygon_interior_point(poly_a).is_some_and(|pt| point_strictly_in_polygon(pt, poly_b))
        || polygon_interior_point(poly_b).is_some_and(|pt| point_strictly_in_polygon(pt, poly_a))
    {
        return true;
    }
    for i in 0..poly_a.len() {
        let a1 = poly_a[i];
        let a2 = poly_a[(i + 1) % poly_a.len()];
        let mid_a = PointMm::new((a1.x + a2.x) * 0.5, (a1.y + a2.y) * 0.5);
        if point_strictly_in_polygon(mid_a, poly_b) {
            return true;
        }
        for j in 0..poly_b.len() {
            let b1 = poly_b[j];
            let b2 = poly_b[(j + 1) % poly_b.len()];
            if segment_strict_intersection(a1, a2, b1, b2).is_some() {
                return true;
            }
        }
    }
    for j in 0..poly_b.len() {
        let b1 = poly_b[j];
        let b2 = poly_b[(j + 1) % poly_b.len()];
        let mid_b = PointMm::new((b1.x + b2.x) * 0.5, (b1.y + b2.y) * 0.5);
        if point_strictly_in_polygon(mid_b, poly_a) {
            return true;
        }
    }
    false
}

/// Returns `true` if two simple polygons overlap or share a boundary point.
#[must_use]
pub fn polygons_overlap(poly_a: &[PointMm], poly_b: &[PointMm]) -> bool {
    if poly_a.len() < 3 || poly_b.len() < 3 {
        return false;
    }
    if poly_a.iter().any(|&pt| point_in_polygon(pt, poly_b))
        || poly_b.iter().any(|&pt| point_in_polygon(pt, poly_a))
    {
        return true;
    }
    for i in 0..poly_a.len() {
        let a1 = poly_a[i];
        let a2 = poly_a[(i + 1) % poly_a.len()];
        for j in 0..poly_b.len() {
            let b1 = poly_b[j];
            let b2 = poly_b[(j + 1) % poly_b.len()];
            if segments_intersect(a1, a2, b1, b2) {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_some_close(actual: Option<f64>, expected: f64, tol: f64) {
        assert!(
            actual.is_some_and(|val| (val - expected).abs() <= tol),
            "expected Some({expected}) +/- {tol}, got {actual:?}"
        );
    }

    #[test]
    fn parses_owo_consolidated_passive_values() {
        assert_eq!(parse_resistance_ohms("RESISTOR_0603_0R"), Some(0.0));
        assert_eq!(parse_resistance_ohms("RESISTOR_0603_27R4"), Some(27.4));
        assert_eq!(parse_resistance_ohms("RESISTOR_0603_5K1"), Some(5_100.0));
        assert_eq!(parse_resistance_ohms("RESISTOR_0603_49K9"), Some(49_900.0));
        assert_eq!(parse_resistance_ohms("RESISTOR_0603_330K"), Some(330_000.0));
        assert_some_close(parse_resistance_ohms("4.99kΩ"), 4_990.0, 1e-6);
        assert_some_close(parse_resistance_ohms("100mΩ"), 0.1, 1e-9);
        assert_some_close(parse_resistance_ohms("10MΩ"), 10_000_000.0, 1e-3);
        assert_eq!(parse_resistance_ohms("NaN"), None);
        assert_eq!(parse_resistance_ohms("-10"), None);

        assert_eq!(parse_capacitance_uf("CAPACITOR_0603_100NF"), Some(0.1));
        assert_eq!(parse_capacitance_uf("CAPACITOR_0603_2UF2"), Some(2.2));
        assert_eq!(parse_capacitance_uf("CAPACITOR_0603_4UF7"), Some(4.7));
        assert_eq!(parse_capacitance_uf("CAPACITOR_0805_22UF"), Some(22.0));
        assert_eq!(parse_capacitance_uf("4.7µF"), Some(4.7));
        assert_some_close(parse_capacitance_uf("CAPACITOR_0603_15PF"), 15e-6, 1e-12);

        assert_eq!(
            parse_inductance_uh("TDK_SPM4020T_3R3M_POWER_INDUCTOR"),
            Some(3.3)
        );
        assert_eq!(parse_inductance_uh("3.3µH"), Some(3.3));
        assert_eq!(parse_resistance_ohms(""), None);
        assert_eq!(parse_capacitance_uf("ESP32_S3"), None);
    }

    #[test]
    fn geometry_angles_and_polygon_intersections_hold_at_boundaries() {
        let v = PointMm::new(0.0, 0.0);
        let left = PointMm::new(-1.0, 0.0);
        let up = PointMm::new(0.0, 1.0);
        let right = PointMm::new(1.0, 0.0);
        let diag_135 = PointMm::new(1.0, 1.0);

        assert_some_close(interior_angle_deg(v, left, up), 90.0, 1e-6);
        assert_some_close(interior_angle_deg(v, left, diag_135), 135.0, 1e-6);
        assert_some_close(interior_angle_deg(v, left, right), 180.0, 1e-6);
        assert_eq!(
            interior_angle_deg(v, PointMm::new(f64::NAN, 0.0), right),
            None
        );

        let box_poly = RectMm::new(0.0, 10.5, 9.5, 33.5).to_polygon();
        assert!(segment_intersects_polygon(
            PointMm::new(-5.0, 20.0),
            PointMm::new(15.0, 20.0),
            &box_poly
        ));
        assert!(!segment_intersects_polygon(
            PointMm::new(10.0, 10.5),
            PointMm::new(10.0, 33.5),
            &box_poly
        ));
    }
}

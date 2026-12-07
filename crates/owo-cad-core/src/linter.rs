//! OwO 7-Rule schematic & PCB linter producing deterministic JSON-serializable `LintReport`s.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::connectivity::{collect_passive_skus, collect_rail_capacitors_from_design};
use crate::emit::validate_project_local_uri;
use crate::ir::{
    CopperLayer, DesignIr, OWO_CUSTOM_LIBRARY_NAME, PadDef, PadKind, TrackArc, TrackSegment,
};
use crate::units::{
    PointMm, RectMm, interior_angle_deg, point_in_polygon, point_to_segment_distance_mm,
    polygons_overlap, polygons_strictly_overlap, segment_intersects_polygon,
    segment_strict_intersection,
};

/// Coordinate coincidence tolerance in millimeters for trace vertices and junctions.
const VERTEX_MATCH_TOL_MM: f64 = 1e-4;

/// One of the seven mandatory OwO schematic and PCB layout guiding rules (`AGENTS.md` Rules 1–7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OwORule {
    /// Rule 1: Local bulk + HF decoupling and USB-IF `<= 10 uF` unswitched VBUS cap ceiling.
    Rule1DecouplingAndVbus,
    /// Rule 2: Straight, clean signal routing (no zero-length, duplicate, or excessive meanders).
    Rule2StraightRouting,
    /// Rule 3: Zero `90 deg` bends, unchamfered `90 deg` T-junctions, or `< 130 deg` trace corners.
    Rule3ZeroNinetyDegreeBends,
    /// Rule 4: 4-layer Black & Gold stackup, unbroken `In1.Cu` (`L2`) `GND` plane, zero copper in RF keepouts.
    Rule4StackupPlanesAndKeepouts,
    /// Rule 5: Verbose plain-English naming (`RULE-029`, zero banned cryptic shorthand).
    Rule5VerboseNaming,
    /// Rule 6: 100% `OwO-Custom-Parts` custom library purity and `${KIPRJMOD}` library tables.
    Rule6CustomLibraryPurity,
    /// Rule 7: Aggressive passive R/C/L BOM SKU consolidation.
    Rule7BomConsolidation,
}

impl OwORule {
    /// Returns the 1-based rule number (`1..=7`).
    #[must_use]
    pub const fn number(self) -> u8 {
        match self {
            Self::Rule1DecouplingAndVbus => 1,
            Self::Rule2StraightRouting => 2,
            Self::Rule3ZeroNinetyDegreeBends => 3,
            Self::Rule4StackupPlanesAndKeepouts => 4,
            Self::Rule5VerboseNaming => 5,
            Self::Rule6CustomLibraryPurity => 6,
            Self::Rule7BomConsolidation => 7,
        }
    }
}

/// Diagnostic severity for a lint finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LintSeverity {
    /// Hard rule violation that fails the lint gate.
    Error,
    /// Advisory diagnostic that does not fail the lint gate.
    Warning,
}

/// Optional source location metadata attached to a `LintFinding`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct LintLocation {
    /// Component reference designator, if applicable.
    pub component: Option<String>,
    /// Net name, if applicable.
    pub net: Option<String>,
    /// Copper layer, if applicable.
    pub layer: Option<CopperLayer>,
    /// Board/schematic coordinate in millimeters, if applicable.
    pub at: Option<PointMm>,
}

/// Single diagnostic finding produced by the OwO 7-Rule linter.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LintFinding {
    /// OwO guiding rule violated.
    pub rule: OwORule,
    /// Diagnostic severity.
    pub severity: LintSeverity,
    /// Stable machine-readable diagnostic code (for example `"RULE3_SHARP_TRACE_CORNER"`).
    pub code: String,
    /// Human-readable explanation of the violation.
    pub message: String,
    /// Optional location context.
    pub location: Option<LintLocation>,
}

/// Quantitative metrics recorded during a 7-Rule lint pass.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct LintMetrics {
    /// Minimum interior trace corner angle observed in degrees (if any corners exist).
    pub min_bend_angle_deg: Option<f64>,
    /// Maximum total unswitched VBUS capacitance observed in microfarads.
    pub max_unswitched_vbus_uf: f64,
    /// Unique passive resistor SKUs counted.
    pub unique_resistor_skus: usize,
    /// Unique passive capacitor SKUs counted.
    pub unique_capacitor_skus: usize,
    /// Unique passive inductor SKUs counted.
    pub unique_inductor_skus: usize,
}

/// Structured, JSON-serializable report returned by [`lint_design`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LintReport {
    /// Target project name.
    pub project_name: String,
    /// True when `error_count == 0`.
    pub passed: bool,
    /// Total `LintSeverity::Error` findings.
    pub error_count: usize,
    /// Total `LintSeverity::Warning` findings.
    pub warning_count: usize,
    /// Deterministic ordered list of findings.
    pub findings: Vec<LintFinding>,
    /// Quantitative summary metrics.
    pub metrics: LintMetrics,
}

/// Configurable thresholds for the OwO 7-Rule linter.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LintConfig {
    /// Reference ground net name (default `"GND"`).
    pub ground_net: String,
    /// Unswitched USB VBUS rail net names subject to the `<= 10 uF` USB-IF cap ceiling.
    pub unswitched_vbus_nets: BTreeSet<String>,
    /// Power rails required to have local bulk + HF decoupling capacitors to `ground_net`.
    pub required_decoupled_rails: BTreeSet<String>,
    /// Maximum allowed unswitched VBUS capacitance in microfarads (default `10.0`).
    pub max_vbus_capacitance_uf: f64,
    /// Minimum allowed interior corner angle in degrees (default `130.0`, rejecting `90 deg` and `< 130 deg`).
    pub min_bend_angle_deg: f64,
    /// Maximum allowed meander detour ratio (total track length / direct span) for simple two-endpoint runs.
    pub max_meander_ratio: f64,
    /// Banned cryptic shorthand net tokens (`RULE-029`).
    pub banned_net_tokens: BTreeSet<String>,
    /// Allowed short standard net names (such as `"GND"`).
    pub allowed_short_nets: BTreeSet<String>,
    /// Minimum character length for non-allowlisted net names (default `6`).
    pub min_net_name_len: usize,
    /// Required project-owned library name (`"OwO-Custom-Parts"`).
    pub required_library: String,
    /// Maximum unique passive resistor SKUs (default `14`).
    pub max_resistor_skus: usize,
    /// Maximum unique passive capacitor SKUs (default `8`).
    pub max_capacitor_skus: usize,
    /// Maximum unique passive inductor SKUs (default `1`).
    pub max_inductor_skus: usize,
    /// Maximum combined passive R/C/L SKUs (default `23`).
    pub max_total_passive_skus: usize,
}

impl LintConfig {
    /// Returns the locked OwO hardware family default lint thresholds (`ADR-0011`, `ADR-0012`, `AGENTS.md`).
    #[must_use]
    pub fn owo_defaults() -> Self {
        let banned_net_tokens = [
            "AMP_EN",
            "PDET",
            "OCS1",
            "OCS2",
            "OCS3",
            "OCS4",
            "LCD_CLK",
            "LCD_CS",
            "P4_SW",
            "SPK_P",
            "SPK_N",
            "RGB_DIN",
            "TP_IO0",
            "DOCK_DET_N",
            "VBUS_USBC",
            "VBUS_POGO",
            "5V_SYS",
            "3V3_SYS",
            "1V1_DVDD",
            "KEY1_L",
            "KEY2_M",
            "KEY3_R",
            "USB_SRC_DET",
            "PR1_DIV",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();

        let allowed_short_nets = ["GND"].into_iter().map(str::to_owned).collect();
        let unswitched_vbus_nets = ["USB_HOST_5V_VBUS"]
            .into_iter()
            .map(str::to_owned)
            .collect();

        Self {
            ground_net: "GND".to_owned(),
            unswitched_vbus_nets,
            required_decoupled_rails: BTreeSet::new(),
            max_vbus_capacitance_uf: 10.0,
            min_bend_angle_deg: 130.0,
            max_meander_ratio: 4.0,
            banned_net_tokens,
            allowed_short_nets,
            min_net_name_len: 6,
            required_library: OWO_CUSTOM_LIBRARY_NAME.to_owned(),
            max_resistor_skus: 14,
            max_capacitor_skus: 8,
            max_inductor_skus: 1,
            max_total_passive_skus: 23,
        }
    }
}

impl Default for LintConfig {
    fn default() -> Self {
        Self::owo_defaults()
    }
}

/// Runs all seven OwO schematic & PCB guiding rule checks on `design`.
#[must_use]
pub fn lint_design(design: &DesignIr, config: &LintConfig) -> LintReport {
    let mut findings = Vec::new();
    let mut metrics = LintMetrics::default();

    let mut grouped_tracks: BTreeMap<(CopperLayer, &str), Vec<&TrackSegment>> = BTreeMap::new();
    for seg in &design.tracks {
        if seg.start.distance_to(seg.end) < VERTEX_MATCH_TOL_MM {
            findings.push(LintFinding {
                rule: OwORule::Rule2StraightRouting,
                severity: LintSeverity::Error,
                code: "RULE2_DEGENERATE_TRACK".to_owned(),
                message: format!(
                    "zero-length track segment on net '{}' ({})",
                    seg.net,
                    seg.layer.as_kicad_name()
                ),
                location: Some(LintLocation {
                    net: Some(seg.net.clone()),
                    layer: Some(seg.layer),
                    at: Some(seg.start),
                    ..LintLocation::default()
                }),
            });
            continue;
        }
        grouped_tracks
            .entry((seg.layer, seg.net.as_str()))
            .or_default()
            .push(seg);
    }

    lint_rule_1_decoupling_and_vbus(design, config, &mut findings, &mut metrics);
    lint_rule_2_straight_routing(&grouped_tracks, config, &mut findings);
    lint_rule_3_zero_ninety_degree_bends(
        &grouped_tracks,
        &design.arcs,
        &design.vias,
        config,
        &mut findings,
        &mut metrics,
    );
    lint_rule_4_stackup_planes_and_keepouts(design, config, &mut findings);
    lint_rule_5_verbose_naming(design, config, &mut findings);
    lint_rule_6_library_purity(design, config, &mut findings);
    lint_rule_7_bom_consolidation(design, config, &mut findings, &mut metrics);

    let error_count = findings
        .iter()
        .filter(|f| f.severity == LintSeverity::Error)
        .count();
    let warning_count = findings
        .iter()
        .filter(|f| f.severity == LintSeverity::Warning)
        .count();

    LintReport {
        project_name: design.project_name.clone(),
        passed: error_count == 0,
        error_count,
        warning_count,
        findings,
        metrics,
    }
}

/// Checks Rule 1: `<= 10 uF` unswitched VBUS ceiling, local bulk + HF decoupling, and parseable capacitor values.
fn lint_rule_1_decoupling_and_vbus(
    design: &DesignIr,
    config: &LintConfig,
    findings: &mut Vec<LintFinding>,
    metrics: &mut LintMetrics,
) {
    for rail in &config.unswitched_vbus_nets {
        let caps = collect_rail_capacitors_from_design(design, rail, &config.ground_net);
        for (refdes, raw_val) in &caps.unparseable {
            findings.push(LintFinding {
                rule: OwORule::Rule1DecouplingAndVbus,
                severity: LintSeverity::Error,
                code: "RULE1_UNPARSEABLE_CAPACITOR".to_owned(),
                message: format!(
                    "capacitor '{refdes}' on VBUS rail '{rail}' has unparseable value '{raw_val}'"
                ),
                location: Some(LintLocation {
                    component: Some(refdes.clone()),
                    net: Some(rail.clone()),
                    ..LintLocation::default()
                }),
            });
        }
        let total_uf = caps.total_uf();
        if total_uf > metrics.max_unswitched_vbus_uf {
            metrics.max_unswitched_vbus_uf = total_uf;
        }
        if total_uf > config.max_vbus_capacitance_uf + 1e-6 {
            findings.push(LintFinding {
                rule: OwORule::Rule1DecouplingAndVbus,
                severity: LintSeverity::Error,
                code: "RULE1_VBUS_CAP_EXCEEDED".to_owned(),
                message: format!(
                    "unswitched VBUS rail '{rail}' capacitance {total_uf:.3} uF exceeds USB-IF {:.3} uF ceiling",
                    config.max_vbus_capacitance_uf
                ),
                location: Some(LintLocation {
                    net: Some(rail.clone()),
                    ..LintLocation::default()
                }),
            });
        }
    }

    for rail in &config.required_decoupled_rails {
        let caps = collect_rail_capacitors_from_design(design, rail, &config.ground_net);
        let has_bulk = caps.has_bulk(1.0);
        let has_hf = caps.has_hf(0.15);
        if !has_bulk || !has_hf {
            findings.push(LintFinding {
                rule: OwORule::Rule1DecouplingAndVbus,
                severity: LintSeverity::Error,
                code: "RULE1_MISSING_DECOUPLING".to_owned(),
                message: format!(
                    "power rail '{rail}' requires both local bulk (>=1 uF, present={has_bulk}) and HF bypass (<=100 nF, present={has_hf}) capacitors to '{}'",
                    config.ground_net
                ),
                location: Some(LintLocation {
                    net: Some(rail.clone()),
                    ..LintLocation::default()
                }),
            });
        }
    }
}

/// Builds a canonical direction-invariant quantized key for duplicate segment detection.
fn canonical_segment_key(seg: &TrackSegment) -> (i64, i64, i64, i64) {
    let a = (
        (seg.start.x * 10_000.0).round() as i64,
        (seg.start.y * 10_000.0).round() as i64,
    );
    let b = (
        (seg.end.x * 10_000.0).round() as i64,
        (seg.end.y * 10_000.0).round() as i64,
    );
    if a <= b {
        (a.0, a.1, b.0, b.1)
    } else {
        (b.0, b.1, a.0, a.1)
    }
}

/// Checks Rule 2: duplicate tracks and gratuitous meanders on unbranched chains.
fn lint_rule_2_straight_routing(
    grouped: &BTreeMap<(CopperLayer, &str), Vec<&TrackSegment>>,
    config: &LintConfig,
    findings: &mut Vec<LintFinding>,
) {
    for (&(layer, net), segments) in grouped {
        let mut seen = BTreeSet::new();
        for seg in segments {
            let key = canonical_segment_key(seg);
            if !seen.insert(key) {
                findings.push(LintFinding {
                    rule: OwORule::Rule2StraightRouting,
                    severity: LintSeverity::Error,
                    code: "RULE2_DUPLICATE_TRACK".to_owned(),
                    message: format!(
                        "duplicate overlapping track segment on net '{net}' ({})",
                        layer.as_kicad_name()
                    ),
                    location: Some(LintLocation {
                        net: Some(net.to_owned()),
                        layer: Some(layer),
                        at: Some(seg.start),
                        ..LintLocation::default()
                    }),
                });
            }
        }

        if segments.len() >= 4 {
            let mut vertex_degree: BTreeMap<(i64, i64), (PointMm, usize)> = BTreeMap::new();
            let mut total_len = 0.0;
            for seg in segments {
                total_len += seg.start.distance_to(seg.end);
                for pt in [seg.start, seg.end] {
                    let q = (
                        (pt.x * 1_000.0).round() as i64,
                        (pt.y * 1_000.0).round() as i64,
                    );
                    vertex_degree
                        .entry(q)
                        .and_modify(|(_, deg)| *deg += 1)
                        .or_insert((pt, 1));
                }
            }
            let endpoints: Vec<PointMm> = vertex_degree
                .values()
                .filter(|(_, deg)| *deg == 1)
                .map(|(pt, _)| *pt)
                .collect();
            let max_deg = vertex_degree
                .values()
                .map(|(_, deg)| *deg)
                .max()
                .unwrap_or(0);
            if endpoints.len() == 2 && max_deg <= 2 {
                let direct = endpoints[0].distance_to(endpoints[1]);
                if direct >= 1.0 && (total_len / direct) > config.max_meander_ratio {
                    findings.push(LintFinding {
                        rule: OwORule::Rule2StraightRouting,
                        severity: LintSeverity::Error,
                        code: "RULE2_EXCESSIVE_MEANDER".to_owned(),
                        message: format!(
                            "gratuitous meander on net '{net}' ({}): length {total_len:.2} mm vs direct {direct:.2} mm (ratio {:.2} > {:.2})",
                            layer.as_kicad_name(),
                            total_len / direct,
                            config.max_meander_ratio
                        ),
                        location: Some(LintLocation {
                            net: Some(net.to_owned()),
                            layer: Some(layer),
                            at: Some(endpoints[0]),
                            ..LintLocation::default()
                        }),
                    });
                }
            }
        }
    }
}

/// Records the smallest trace bend angle encountered into `metrics`.
fn record_min_angle(metrics: &mut LintMetrics, angle_deg: f64) {
    metrics.min_bend_angle_deg = Some(match metrics.min_bend_angle_deg {
        Some(existing) => existing.min(angle_deg),
        None => angle_deg,
    });
}

/// Returns `true` if a third segment in `segments` acts as a chamfer fillet bridging the T-junction at `vertex`.
fn has_chamfer_fillet(
    vertex: PointMm,
    stem_other: PointMm,
    main_s: PointMm,
    main_e: PointMm,
    segments: &[&TrackSegment],
) -> bool {
    segments.iter().any(|seg| {
        let on_stem = |pt: PointMm| {
            !pt.approx_eq(vertex, VERTEX_MATCH_TOL_MM)
                && point_to_segment_distance_mm(pt, vertex, stem_other) <= VERTEX_MATCH_TOL_MM
        };
        let on_main = |pt: PointMm| {
            !pt.approx_eq(vertex, VERTEX_MATCH_TOL_MM)
                && point_to_segment_distance_mm(pt, main_s, main_e) <= VERTEX_MATCH_TOL_MM
        };
        (on_stem(seg.start) && on_main(seg.end)) || (on_stem(seg.end) && on_main(seg.start))
    })
}

/// Computes an outgoing tangent point from an arc endpoint (`at_start` = true for `arc.start`, false for `arc.end`).
fn arc_tangent_target(arc: &TrackArc, at_start: bool) -> PointMm {
    let a = arc.start;
    let b = arc.mid;
    let c = arc.end;
    let d = 2.0 * (a.x * (b.y - c.y) + b.x * (c.y - a.y) + c.x * (a.y - b.y));
    let endpoint = if at_start { a } else { c };
    if d.abs() <= 1e-9 {
        return b;
    }
    let a2 = a.x * a.x + a.y * a.y;
    let b2 = b.x * b.x + b.y * b.y;
    let c2 = c.x * c.x + c.y * c.y;
    let cx = (a2 * (b.y - c.y) + b2 * (c.y - a.y) + c2 * (a.y - b.y)) / d;
    let cy = (a2 * (c.x - b.x) + b2 * (a.x - c.x) + c2 * (b.x - a.x)) / d;

    let rx = endpoint.x - cx;
    let ry = endpoint.y - cy;
    // Choose the tangent perpendicular to radius pointing toward `arc.mid`.
    let t1 = PointMm::new(-ry, rx);
    let to_mid_x = b.x - endpoint.x;
    let to_mid_y = b.y - endpoint.y;
    let dot = t1.x * to_mid_x + t1.y * to_mid_y;
    if dot >= 0.0 {
        PointMm::new(endpoint.x + t1.x, endpoint.y + t1.y)
    } else {
        PointMm::new(endpoint.x - t1.x, endpoint.y - t1.y)
    }
}

/// Returns `true` if `vertex` (and its trace half-width) lies safely inside a same-net/same-layer
/// circular via annular ring so no exposed sharp copper corner protrudes outside the pad.
fn vertex_covered_by_via(
    vertex: PointMm,
    layer: CopperLayer,
    net: &str,
    max_trace_width_mm: f64,
    vias: &[crate::ir::ViaDef],
) -> bool {
    let target_idx = layer.stackup_index();
    vias.iter().any(|via| {
        if via.net != net {
            return false;
        }
        let lo = via
            .layers
            .0
            .stackup_index()
            .min(via.layers.1.stackup_index());
        let hi = via
            .layers
            .0
            .stackup_index()
            .max(via.layers.1.stackup_index());
        let inner_radius = (via.size_mm * 0.5 - max_trace_width_mm * 0.5).max(VERTEX_MATCH_TOL_MM);
        target_idx >= lo && target_idx <= hi && vertex.distance_to(via.at) <= inner_radius
    })
}

/// Checks Rule 3: rejects `< 130 deg` corners, unchamfered T-junctions, sharp X-crossings, and sharp segment-to-arc corners.
fn lint_rule_3_zero_ninety_degree_bends(
    grouped: &BTreeMap<(CopperLayer, &str), Vec<&TrackSegment>>,
    arcs: &[TrackArc],
    vias: &[crate::ir::ViaDef],
    config: &LintConfig,
    findings: &mut Vec<LintFinding>,
    metrics: &mut LintMetrics,
) {
    for (&(layer, net), segments) in grouped {
        for i in 0..segments.len() {
            for j in (i + 1)..segments.len() {
                let a = segments[i];
                let b = segments[j];

                let shared_cases = [
                    (a.start, a.end, b.start, b.end),
                    (a.start, a.end, b.end, b.start),
                    (a.end, a.start, b.start, b.end),
                    (a.end, a.start, b.end, b.start),
                ];
                let mut matched_endpoint = false;
                for (va, other_a, vb, other_b) in shared_cases {
                    if va.approx_eq(vb, VERTEX_MATCH_TOL_MM) {
                        matched_endpoint = true;
                        // Two traces fanning out of a circular via pad form no exposed copper corner.
                        if vertex_covered_by_via(va, layer, net, a.width_mm.max(b.width_mm), vias) {
                            continue;
                        }
                        if let Some(angle) = interior_angle_deg(va, other_a, other_b) {
                            record_min_angle(metrics, angle);
                            if angle < config.min_bend_angle_deg - 1e-3 {
                                findings.push(LintFinding {
                                    rule: OwORule::Rule3ZeroNinetyDegreeBends,
                                    severity: LintSeverity::Error,
                                    code: "RULE3_SHARP_TRACE_CORNER".to_owned(),
                                    message: format!(
                                        "illegal {:.1} deg trace corner on net '{net}' ({}) — minimum allowed interior angle is {:.1} deg",
                                        angle,
                                        layer.as_kicad_name(),
                                        config.min_bend_angle_deg
                                    ),
                                    location: Some(LintLocation {
                                        net: Some(net.to_owned()),
                                        layer: Some(layer),
                                        at: Some(va),
                                        ..LintLocation::default()
                                    }),
                                });
                            }
                        }
                    }
                }
                if matched_endpoint {
                    continue;
                }

                let t_checks = [
                    (a.start, a.end, b.start, b.end),
                    (a.end, a.start, b.start, b.end),
                    (b.start, b.end, a.start, a.end),
                    (b.end, b.start, a.start, a.end),
                ];
                let mut matched_t = false;
                for (pt, other_pt, seg_s, seg_e) in t_checks {
                    if !pt.approx_eq(seg_s, VERTEX_MATCH_TOL_MM)
                        && !pt.approx_eq(seg_e, VERTEX_MATCH_TOL_MM)
                        && point_to_segment_distance_mm(pt, seg_s, seg_e) <= VERTEX_MATCH_TOL_MM
                        && let (Some(ang1), Some(ang2)) = (
                            interior_angle_deg(pt, other_pt, seg_s),
                            interior_angle_deg(pt, other_pt, seg_e),
                        )
                    {
                        matched_t = true;
                        let min_ang = ang1.min(ang2);
                        // Collinear overlapping segments (0/180 deg) form a straight continuation, not a T-junction.
                        if min_ang <= 1e-2
                            || vertex_covered_by_via(
                                pt,
                                layer,
                                net,
                                a.width_mm.max(b.width_mm),
                                vias,
                            )
                            || has_chamfer_fillet(pt, other_pt, seg_s, seg_e, segments)
                        {
                            continue;
                        }
                        record_min_angle(metrics, min_ang);
                        findings.push(LintFinding {
                            rule: OwORule::Rule3ZeroNinetyDegreeBends,
                            severity: LintSeverity::Error,
                            code: "RULE3_UNCHAMFERED_T_JUNCTION".to_owned(),
                            message: format!(
                                "unchamfered {:.1} deg T-junction on net '{net}' ({})",
                                min_ang,
                                layer.as_kicad_name()
                            ),
                            location: Some(LintLocation {
                                net: Some(net.to_owned()),
                                layer: Some(layer),
                                at: Some(pt),
                                ..LintLocation::default()
                            }),
                        });
                    }
                }
                if matched_t {
                    continue;
                }

                if let Some(cross_pt) = segment_strict_intersection(a.start, a.end, b.start, b.end)
                    && !vertex_covered_by_via(
                        cross_pt,
                        layer,
                        net,
                        a.width_mm.max(b.width_mm),
                        vias,
                    )
                    && let Some(ang) = interior_angle_deg(cross_pt, a.start, b.start)
                {
                    let min_ang = ang.min(180.0 - ang);
                    record_min_angle(metrics, min_ang);
                    if min_ang < config.min_bend_angle_deg - 1e-3 {
                        findings.push(LintFinding {
                            rule: OwORule::Rule3ZeroNinetyDegreeBends,
                            severity: LintSeverity::Error,
                            code: "RULE3_CROSSING_SHARP_JUNCTION".to_owned(),
                            message: format!(
                                "sharp {:.1} deg crossing junction on net '{net}' ({})",
                                min_ang,
                                layer.as_kicad_name()
                            ),
                            location: Some(LintLocation {
                                net: Some(net.to_owned()),
                                layer: Some(layer),
                                at: Some(cross_pt),
                                ..LintLocation::default()
                            }),
                        });
                    }
                }
            }
        }

        for arc in arcs
            .iter()
            .filter(|arc| arc.layer == layer && arc.net == net)
        {
            for seg in segments {
                for (arc_end, at_start) in [(arc.start, true), (arc.end, false)] {
                    let seg_other = if seg.start.approx_eq(arc_end, VERTEX_MATCH_TOL_MM) {
                        Some(seg.end)
                    } else if seg.end.approx_eq(arc_end, VERTEX_MATCH_TOL_MM) {
                        Some(seg.start)
                    } else {
                        None
                    };
                    if let Some(other_pt) = seg_other {
                        if vertex_covered_by_via(
                            arc_end,
                            layer,
                            net,
                            seg.width_mm.max(arc.width_mm),
                            vias,
                        ) {
                            continue;
                        }
                        let tangent_pt = arc_tangent_target(arc, at_start);
                        if let Some(angle) = interior_angle_deg(arc_end, other_pt, tangent_pt) {
                            record_min_angle(metrics, angle);
                            if angle < config.min_bend_angle_deg - 1e-3 {
                                findings.push(LintFinding {
                                    rule: OwORule::Rule3ZeroNinetyDegreeBends,
                                    severity: LintSeverity::Error,
                                    code: "RULE3_SHARP_ARC_CORNER".to_owned(),
                                    message: format!(
                                        "sharp {:.1} deg track-to-arc corner on net '{net}' ({})",
                                        angle,
                                        layer.as_kicad_name()
                                    ),
                                    location: Some(LintLocation {
                                        net: Some(net.to_owned()),
                                        layer: Some(layer),
                                        at: Some(arc_end),
                                        ..LintLocation::default()
                                    }),
                                });
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Transforms a footprint-local point into KiCad Y-down PCB coordinates (CCW rotation + `BackCu` Y-mirror).
fn transform_pcb_point(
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

/// Builds the 4-corner board-space copper polygon of a footprint pad.
fn pad_world_polygon(
    fp_origin: PointMm,
    fp_angle_deg: f64,
    on_back: bool,
    pad: &PadDef,
) -> Vec<PointMm> {
    let center = transform_pcb_point(fp_origin, fp_angle_deg, on_back, pad.at);
    let total_angle = fp_angle_deg + pad.angle_deg;
    let hx = pad.size_x_mm * 0.5;
    let hy = pad.size_y_mm * 0.5;
    let local_corners = [
        PointMm::new(-hx, -hy),
        PointMm::new(hx, -hy),
        PointMm::new(hx, hy),
        PointMm::new(-hx, hy),
    ];
    local_corners
        .into_iter()
        .map(|corner| transform_pcb_point(center, total_angle, false, corner))
        .collect()
}

/// Returns `true` if a pad occupies any copper layer in `keepout_layers`.
fn pad_touches_layers(
    pad: &PadDef,
    comp_layer: CopperLayer,
    keepout_layers: &BTreeSet<CopperLayer>,
) -> bool {
    if keepout_layers.is_empty() {
        return false;
    }
    if matches!(pad.kind, PadKind::ThruHole | PadKind::NpThruHole) {
        return true;
    }
    if pad.layers.is_empty() {
        return keepout_layers.contains(&comp_layer);
    }
    let on_back = comp_layer == CopperLayer::BackCu;
    pad.layers
        .iter()
        .any(|layer_name| match layer_name.as_str() {
            "*.Cu" => true,
            "F&B.Cu" => {
                keepout_layers.contains(&CopperLayer::FrontCu)
                    || keepout_layers.contains(&CopperLayer::BackCu)
            }
            "F.Cu" => keepout_layers.contains(if on_back {
                &CopperLayer::BackCu
            } else {
                &CopperLayer::FrontCu
            }),
            "B.Cu" => keepout_layers.contains(if on_back {
                &CopperLayer::FrontCu
            } else {
                &CopperLayer::BackCu
            }),
            other => CopperLayer::from_kicad_name(other)
                .is_some_and(|layer| keepout_layers.contains(&layer)),
        })
}

/// Returns `true` if a via spanning `(l0, l1)` intersects any copper layer in `keepout_layers`.
fn via_touches_layers(
    via_layers: (CopperLayer, CopperLayer),
    keepout_layers: &BTreeSet<CopperLayer>,
) -> bool {
    if keepout_layers.is_empty() {
        return false;
    }
    let lo = via_layers
        .0
        .stackup_index()
        .min(via_layers.1.stackup_index());
    let hi = via_layers
        .0
        .stackup_index()
        .max(via_layers.1.stackup_index());
    keepout_layers.iter().any(|layer| {
        let idx = layer.stackup_index();
        idx >= lo && idx <= hi
    })
}

/// Transforms a footprint courtyard rectangle into a board-space polygon.
fn courtyard_world_polygon(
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

/// Checks Rule 4: 4-layer Black & Gold finish, unbroken `In1.Cu` (`L2`) `GND` plane, and zero keepout intrusions.
fn lint_rule_4_stackup_planes_and_keepouts(
    design: &DesignIr,
    config: &LintConfig,
    findings: &mut Vec<LintFinding>,
) {
    let finish = &design.board_finish;
    if finish.layer_count != 4
        || !finish.solder_mask_color.eq_ignore_ascii_case("black")
        || !finish.silkscreen_color.eq_ignore_ascii_case("white")
        || !finish.copper_finish.eq_ignore_ascii_case("enig")
    {
        findings.push(LintFinding {
            rule: OwORule::Rule4StackupPlanesAndKeepouts,
            severity: LintSeverity::Error,
            code: "RULE4_FINISH_OR_STACKUP".to_owned(),
            message: format!(
                "board must be 4-layer Black & Gold (Black mask, White silkscreen, ENIG); got {}L mask='{}' silk='{}' finish='{}'",
                finish.layer_count,
                finish.solder_mask_color,
                finish.silkscreen_color,
                finish.copper_finish
            ),
            location: None,
        });
    }

    let has_l2_gnd = design.zones.iter().any(|z| {
        z.layer == CopperLayer::Inner1Cu && z.net == config.ground_net && z.polygon.len() >= 3
    });
    if !has_l2_gnd {
        findings.push(LintFinding {
            rule: OwORule::Rule4StackupPlanesAndKeepouts,
            severity: LintSeverity::Error,
            code: "RULE4_MISSING_L2_GND_PLANE".to_owned(),
            message: format!(
                "In1.Cu (L2) is missing a solid '{}' reference plane zone",
                config.ground_net
            ),
            location: Some(LintLocation {
                net: Some(config.ground_net.clone()),
                layer: Some(CopperLayer::Inner1Cu),
                ..LintLocation::default()
            }),
        });
    }

    for seg in &design.tracks {
        if seg.layer == CopperLayer::Inner1Cu && seg.net != config.ground_net {
            findings.push(LintFinding {
                rule: OwORule::Rule4StackupPlanesAndKeepouts,
                severity: LintSeverity::Error,
                code: "RULE4_L2_GND_PLANE_SLOT".to_owned(),
                message: format!(
                    "non-GND track on net '{}' splits the unbroken In1.Cu (L2) GND reference plane",
                    seg.net
                ),
                location: Some(LintLocation {
                    net: Some(seg.net.clone()),
                    layer: Some(CopperLayer::Inner1Cu),
                    at: Some(seg.start),
                    ..LintLocation::default()
                }),
            });
        }
    }
    for arc in &design.arcs {
        if arc.layer == CopperLayer::Inner1Cu && arc.net != config.ground_net {
            findings.push(LintFinding {
                rule: OwORule::Rule4StackupPlanesAndKeepouts,
                severity: LintSeverity::Error,
                code: "RULE4_L2_GND_PLANE_SLOT".to_owned(),
                message: format!(
                    "non-GND arc on net '{}' splits the unbroken In1.Cu (L2) GND reference plane",
                    arc.net
                ),
                location: Some(LintLocation {
                    net: Some(arc.net.clone()),
                    layer: Some(CopperLayer::Inner1Cu),
                    at: Some(arc.start),
                    ..LintLocation::default()
                }),
            });
        }
    }
    for zone in &design.zones {
        if zone.layer == CopperLayer::Inner1Cu && zone.net != config.ground_net {
            findings.push(LintFinding {
                rule: OwORule::Rule4StackupPlanesAndKeepouts,
                severity: LintSeverity::Error,
                code: "RULE4_L2_GND_PLANE_SLOT".to_owned(),
                message: format!(
                    "non-GND copper zone on net '{}' cuts the unbroken In1.Cu (L2) GND plane",
                    zone.net
                ),
                location: Some(LintLocation {
                    net: Some(zone.net.clone()),
                    layer: Some(CopperLayer::Inner1Cu),
                    ..LintLocation::default()
                }),
            });
        }
    }

    for keepout in &design.keepouts {
        if keepout.polygon.len() < 3 {
            continue;
        }
        if keepout.disallow_tracks {
            for seg in &design.tracks {
                if keepout.layers.contains(&seg.layer)
                    && segment_intersects_polygon(seg.start, seg.end, &keepout.polygon)
                {
                    findings.push(LintFinding {
                        rule: OwORule::Rule4StackupPlanesAndKeepouts,
                        severity: LintSeverity::Error,
                        code: "RULE4_KEEPOUT_TRACK_INTRUSION".to_owned(),
                        message: format!(
                            "track on net '{}' ({}) intrudes into keepout '{}'",
                            seg.net,
                            seg.layer.as_kicad_name(),
                            keepout.name
                        ),
                        location: Some(LintLocation {
                            net: Some(seg.net.clone()),
                            layer: Some(seg.layer),
                            at: Some(seg.start),
                            ..LintLocation::default()
                        }),
                    });
                }
            }
            for arc in &design.arcs {
                if keepout.layers.contains(&arc.layer)
                    && (segment_intersects_polygon(arc.start, arc.mid, &keepout.polygon)
                        || segment_intersects_polygon(arc.mid, arc.end, &keepout.polygon))
                {
                    findings.push(LintFinding {
                        rule: OwORule::Rule4StackupPlanesAndKeepouts,
                        severity: LintSeverity::Error,
                        code: "RULE4_KEEPOUT_TRACK_INTRUSION".to_owned(),
                        message: format!(
                            "arc on net '{}' ({}) intrudes into keepout '{}'",
                            arc.net,
                            arc.layer.as_kicad_name(),
                            keepout.name
                        ),
                        location: Some(LintLocation {
                            net: Some(arc.net.clone()),
                            layer: Some(arc.layer),
                            at: Some(arc.mid),
                            ..LintLocation::default()
                        }),
                    });
                }
            }
        }

        if keepout.disallow_vias {
            for via in &design.vias {
                if via_touches_layers(via.layers, &keepout.layers)
                    && via_intersects_polygon(via.at, via.size_mm * 0.5, &keepout.polygon)
                {
                    findings.push(LintFinding {
                        rule: OwORule::Rule4StackupPlanesAndKeepouts,
                        severity: LintSeverity::Error,
                        code: "RULE4_KEEPOUT_VIA_INTRUSION".to_owned(),
                        message: format!(
                            "via on net '{}' at ({:.2}, {:.2}) intrudes into keepout '{}'",
                            via.net, via.at.x, via.at.y, keepout.name
                        ),
                        location: Some(LintLocation {
                            net: Some(via.net.clone()),
                            at: Some(via.at),
                            ..LintLocation::default()
                        }),
                    });
                }
            }
        }

        if keepout.disallow_copperpour {
            for zone in &design.zones {
                if !keepout.layers.contains(&zone.layer) {
                    continue;
                }
                // Filled KiCad copper pours are clipped flush to keepout boundaries, so check strict interior overlap.
                let overlaps = if zone.filled_polygons.is_empty() {
                    polygons_overlap(&zone.polygon, &keepout.polygon)
                } else {
                    zone.filled_polygons
                        .iter()
                        .any(|poly| polygons_strictly_overlap(poly, &keepout.polygon))
                };
                if overlaps {
                    findings.push(LintFinding {
                        rule: OwORule::Rule4StackupPlanesAndKeepouts,
                        severity: LintSeverity::Error,
                        code: "RULE4_KEEPOUT_POUR_INTRUSION".to_owned(),
                        message: format!(
                            "copper zone on net '{}' ({}) intrudes into keepout '{}'",
                            zone.net,
                            zone.layer.as_kicad_name(),
                            keepout.name
                        ),
                        location: Some(LintLocation {
                            net: Some(zone.net.clone()),
                            layer: Some(zone.layer),
                            ..LintLocation::default()
                        }),
                    });
                }
            }
        }

        if keepout.disallow_pads {
            for comp in design.components.values() {
                if !comp.on_board {
                    continue;
                }
                let on_back = comp.pcb_layer == CopperLayer::BackCu;
                if let Some(fp) = design.footprint_for(comp) {
                    for pad in fp.pads.values() {
                        if !pad_touches_layers(pad, comp.pcb_layer, &keepout.layers) {
                            continue;
                        }
                        let pad_poly =
                            pad_world_polygon(comp.pcb_position, comp.pcb_angle_deg, on_back, pad);
                        if polygons_overlap(&pad_poly, &keepout.polygon) {
                            let world_center = transform_pcb_point(
                                comp.pcb_position,
                                comp.pcb_angle_deg,
                                on_back,
                                pad.at,
                            );
                            findings.push(LintFinding {
                                rule: OwORule::Rule4StackupPlanesAndKeepouts,
                                severity: LintSeverity::Error,
                                code: "RULE4_KEEPOUT_PAD_INTRUSION".to_owned(),
                                message: format!(
                                    "pad {}.{} ({}) intrudes into keepout '{}'",
                                    comp.refdes,
                                    pad.number,
                                    comp.pcb_layer.as_kicad_name(),
                                    keepout.name
                                ),
                                location: Some(LintLocation {
                                    component: Some(comp.refdes.clone()),
                                    layer: Some(comp.pcb_layer),
                                    at: Some(world_center),
                                    ..LintLocation::default()
                                }),
                            });
                        }
                    }
                }
            }
        }

        if keepout.disallow_footprints {
            for comp in design.components.values() {
                if !comp.on_board || !keepout.layers.contains(&comp.pcb_layer) {
                    continue;
                }
                let on_back = comp.pcb_layer == CopperLayer::BackCu;
                let intrudes = match design.footprint_for(comp).and_then(|fp| fp.courtyard) {
                    Some(crtyd) => {
                        let poly = courtyard_world_polygon(
                            comp.pcb_position,
                            comp.pcb_angle_deg,
                            on_back,
                            crtyd,
                        );
                        polygons_overlap(&poly, &keepout.polygon)
                    }
                    None => point_in_polygon(comp.pcb_position, &keepout.polygon),
                };
                if intrudes {
                    findings.push(LintFinding {
                        rule: OwORule::Rule4StackupPlanesAndKeepouts,
                        severity: LintSeverity::Error,
                        code: "RULE4_KEEPOUT_FOOTPRINT_INTRUSION".to_owned(),
                        message: format!(
                            "footprint '{}' ({}) intrudes into keepout '{}'",
                            comp.refdes,
                            comp.pcb_layer.as_kicad_name(),
                            keepout.name
                        ),
                        location: Some(LintLocation {
                            component: Some(comp.refdes.clone()),
                            layer: Some(comp.pcb_layer),
                            at: Some(comp.pcb_position),
                            ..LintLocation::default()
                        }),
                    });
                }
            }
        }
    }
}

/// Returns `true` if a circular via pad of radius `radius_mm` at `center` intersects `polygon`.
fn via_intersects_polygon(center: PointMm, radius_mm: f64, polygon: &[PointMm]) -> bool {
    if point_in_polygon(center, polygon) {
        return true;
    }
    for idx in 0..polygon.len() {
        let a = polygon[idx];
        let b = polygon[(idx + 1) % polygon.len()];
        if point_to_segment_distance_mm(center, a, b) <= radius_mm {
            return true;
        }
    }
    false
}

/// Terse standalone voltage-rail names banned only on exact match so verbose qualified names
/// (e.g. `RP2040_CORE_1V1_DVDD`) pass Rule 5 while bare `1V1_DVDD` still fails.
const EXACT_ONLY_BANNED_NETS: [&str; 1] = ["1V1_DVDD"];

/// Returns `true` if `net_upper` equals `banned_upper` or contains it on underscore token boundaries.
fn contains_banned_token(net_upper: &str, banned_upper: &str) -> bool {
    if banned_upper.is_empty() {
        return false;
    }
    if net_upper == banned_upper {
        return true;
    }
    if EXACT_ONLY_BANNED_NETS.contains(&banned_upper) {
        return false;
    }
    let bytes = net_upper.as_bytes();
    let mut start = 0;
    while let Some(rel) = net_upper[start..].find(banned_upper) {
        let idx = start + rel;
        let end = idx + banned_upper.len();
        let left_ok = idx == 0 || bytes[idx - 1] == b'_';
        let right_ok = end == bytes.len() || bytes[end] == b'_';
        if left_ok && right_ok {
            return true;
        }
        let step = net_upper[idx..].chars().next().map_or(1, char::len_utf8);
        start = idx + step;
    }
    false
}

/// Checks Rule 5: verbose plain-English naming (`RULE-029`) across all schematic and PCB nets.
fn lint_rule_5_verbose_naming(
    design: &DesignIr,
    config: &LintConfig,
    findings: &mut Vec<LintFinding>,
) {
    let mut all_nets = BTreeSet::new();
    for name in design.nets.keys() {
        all_nets.insert(name.as_str());
    }
    for comp in design.components.values() {
        for net in comp.pin_nets.values() {
            all_nets.insert(net.as_str());
        }
    }
    for seg in &design.tracks {
        if !seg.net.is_empty() {
            all_nets.insert(seg.net.as_str());
        }
    }
    for arc in &design.arcs {
        if !arc.net.is_empty() {
            all_nets.insert(arc.net.as_str());
        }
    }
    for via in &design.vias {
        if !via.net.is_empty() {
            all_nets.insert(via.net.as_str());
        }
    }
    for zone in &design.zones {
        if !zone.net.is_empty() {
            all_nets.insert(zone.net.as_str());
        }
    }

    let banned_upper: Vec<String> = config
        .banned_net_tokens
        .iter()
        .map(|s| s.to_ascii_uppercase())
        .collect();

    for net in all_nets {
        let upper = net.to_ascii_uppercase();
        if let Some(hit) = banned_upper
            .iter()
            .find(|tok| contains_banned_token(&upper, tok))
        {
            findings.push(LintFinding {
                rule: OwORule::Rule5VerboseNaming,
                severity: LintSeverity::Error,
                code: "RULE5_CRYPTIC_NET_NAME".to_owned(),
                message: format!(
                    "cryptic/banned net token '{hit}' in net '{net}' violates RULE-029 verbose plain-English naming"
                ),
                location: Some(LintLocation {
                    net: Some(net.to_owned()),
                    ..LintLocation::default()
                }),
            });
            continue;
        }
        if !config.allowed_short_nets.contains(net) && net.len() < config.min_net_name_len {
            findings.push(LintFinding {
                rule: OwORule::Rule5VerboseNaming,
                severity: LintSeverity::Error,
                code: "RULE5_TERSE_NET_NAME".to_owned(),
                message: format!(
                    "net name '{net}' (len={}) is shorter than minimum verbose length {}",
                    net.len(),
                    config.min_net_name_len
                ),
                location: Some(LintLocation {
                    net: Some(net.to_owned()),
                    ..LintLocation::default()
                }),
            });
        }
    }
}

/// Checks Rule 6: 100% `OwO-Custom-Parts` purity and `${KIPRJMOD}` locality on tables and 3D models.
fn lint_rule_6_library_purity(
    design: &DesignIr,
    config: &LintConfig,
    findings: &mut Vec<LintFinding>,
) {
    for comp in design.components.values() {
        if comp.library != config.required_library {
            findings.push(LintFinding {
                rule: OwORule::Rule6CustomLibraryPurity,
                severity: LintSeverity::Error,
                code: "RULE6_FOREIGN_SYMBOL_LIBRARY".to_owned(),
                message: format!(
                    "component '{}' references non-project symbol library '{}' (must be '{}')",
                    comp.refdes, comp.library, config.required_library
                ),
                location: Some(LintLocation {
                    component: Some(comp.refdes.clone()),
                    ..LintLocation::default()
                }),
            });
        }
        if comp.on_board && comp.footprint_library != config.required_library {
            findings.push(LintFinding {
                rule: OwORule::Rule6CustomLibraryPurity,
                severity: LintSeverity::Error,
                code: "RULE6_FOREIGN_FOOTPRINT_LIBRARY".to_owned(),
                message: format!(
                    "component '{}' references non-project footprint library '{}' (must be '{}')",
                    comp.refdes, comp.footprint_library, config.required_library
                ),
                location: Some(LintLocation {
                    component: Some(comp.refdes.clone()),
                    ..LintLocation::default()
                }),
            });
        }
    }

    for (table_kind, entries) in [
        ("sym-lib-table", design.sym_lib_table.as_slice()),
        ("fp-lib-table", design.fp_lib_table.as_slice()),
    ] {
        if !entries
            .iter()
            .any(|entry| entry.name == config.required_library)
        {
            findings.push(LintFinding {
                rule: OwORule::Rule6CustomLibraryPurity,
                severity: LintSeverity::Error,
                code: "RULE6_MISSING_CUSTOM_LIB_TABLE_ENTRY".to_owned(),
                message: format!(
                    "{table_kind} must declare project-owned library '{}'",
                    config.required_library
                ),
                location: None,
            });
        }
        for entry in entries {
            if entry.name != config.required_library {
                findings.push(LintFinding {
                    rule: OwORule::Rule6CustomLibraryPurity,
                    severity: LintSeverity::Error,
                    code: "RULE6_FOREIGN_LIB_TABLE_ENTRY".to_owned(),
                    message: format!(
                        "{table_kind} declares foreign library '{}' (must only use '{}')",
                        entry.name, config.required_library
                    ),
                    location: None,
                });
            }
            if let Err(err) = validate_project_local_uri(&entry.uri) {
                findings.push(LintFinding {
                    rule: OwORule::Rule6CustomLibraryPurity,
                    severity: LintSeverity::Error,
                    code: "RULE6_NON_KIPRJMOD_URI".to_owned(),
                    message: format!("{table_kind} entry '{}': {err}", entry.name),
                    location: None,
                });
            }
        }
    }

    for fp in design.footprints.values() {
        if let Some(model_path) = &fp.model_3d_path
            && let Err(err) = validate_project_local_uri(model_path)
        {
            findings.push(LintFinding {
                rule: OwORule::Rule6CustomLibraryPurity,
                severity: LintSeverity::Error,
                code: "RULE6_NON_KIPRJMOD_MODEL_URI".to_owned(),
                message: format!("footprint '{}' 3D model URI: {err}", fp.name),
                location: None,
            });
        }
    }
}

/// Checks Rule 7: passive R/C/L BOM SKU consolidation ceilings.
fn lint_rule_7_bom_consolidation(
    design: &DesignIr,
    config: &LintConfig,
    findings: &mut Vec<LintFinding>,
    metrics: &mut LintMetrics,
) {
    let skus = collect_passive_skus(design.components.values().map(|comp| {
        (
            comp.refdes.as_str(),
            comp.symbol_name.as_str(),
            comp.value.as_str(),
            comp.mpn.as_deref(),
            comp.dnp,
            comp.in_bom,
        )
    }));

    metrics.unique_resistor_skus = skus.resistors.len();
    metrics.unique_capacitor_skus = skus.capacitors.len();
    metrics.unique_inductor_skus = skus.inductors.len();

    let total = skus.resistors.len() + skus.capacitors.len() + skus.inductors.len();
    for (code, label, count, max_allowed) in [
        (
            "RULE7_RESISTOR_SKU_OVERFLOW",
            "unique resistor",
            skus.resistors.len(),
            config.max_resistor_skus,
        ),
        (
            "RULE7_CAPACITOR_SKU_OVERFLOW",
            "unique capacitor",
            skus.capacitors.len(),
            config.max_capacitor_skus,
        ),
        (
            "RULE7_INDUCTOR_SKU_OVERFLOW",
            "unique inductor",
            skus.inductors.len(),
            config.max_inductor_skus,
        ),
        (
            "RULE7_TOTAL_PASSIVE_SKU_OVERFLOW",
            "total passive R/C/L",
            total,
            config.max_total_passive_skus,
        ),
    ] {
        if count > max_allowed {
            findings.push(LintFinding {
                rule: OwORule::Rule7BomConsolidation,
                severity: LintSeverity::Error,
                code: code.to_owned(),
                message: format!(
                    "{label} SKUs ({count}) exceed consolidated ceiling ({max_allowed})"
                ),
                location: None,
            });
        }
    }
}

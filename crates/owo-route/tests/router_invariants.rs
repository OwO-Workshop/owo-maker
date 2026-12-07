//! Offline TDD acceptance tests for `owo-route` (`RULE-030`, `PROG-019`, `PROG-020`).

use std::error::Error;

use owo_cad_core::ir::CopperLayer;
use owo_cad_core::linter::{LintConfig, lint_design};
use owo_cad_core::units::{RectMm, point_in_polygon, segment_intersects_polygon};
use owo_route::{
    LOCKFILE_SCHEMA_VERSION, LayoutLockfile, LayoutSpec, RouteError, RoutingStage,
    emit_routed_artifacts, route_layout_toml,
};

/// Shared result alias enforcing zero `unwrap`/`expect` in tests (`RULE-025`).
type TestResult = Result<(), Box<dyn Error>>;

/// Builds a rich multi-stage 4-layer `layout.toml` fixture containing:
/// - Stage 1: `In1.Cu` `GND` plane, `In2.Cu` `SYSTEM_3V3_POWER` zone, decoupling caps (`C1`, `C2`), return vias
/// - Stage 2: coupled `90 Ohm` USB 2.0 diff pair (`USB2_HOST_DATA_P` / `USB2_HOST_DATA_N`)
/// - Stage 3: crossing low-speed IO nets (`GPIO_STATUS_LED_DATA`, `POGO_DOCK_POWER_ENABLE`)
/// - All-layer `-X` RF keepout zone (`RF_ANTENNA_KEEPOUT`)
fn multi_stage_fixture_toml(extra_stage3_net: bool) -> String {
    let extra_component_and_net = if extra_stage3_net {
        r#"
[[nets]]
name = "DISPLAY_RESET_SIGNAL"
net_class = "LOW_SPEED_IO"

[[components]]
refdes = "R3"
value = "10k"
footprint_name = "SMD_0603_METRIC_1608"
mpn = "RC0603FR-0710KL"
manufacturer = "Yageo"
at = { x = 18.0, y = 30.0 }
courtyard = { x_min = -1.6, y_min = -0.9, x_max = 1.6, y_max = 0.9 }

  [[components.pads]]
  number = "1"
  at = { x = -0.8, y = 0.0 }
  size_x_mm = 0.9
  size_y_mm = 0.95
  net = "DISPLAY_RESET_SIGNAL"

  [[components.pads]]
  number = "2"
  at = { x = 0.8, y = 0.0 }
  size_x_mm = 0.9
  size_y_mm = 0.95

[[components]]
refdes = "R4"
value = "10k"
footprint_name = "SMD_0603_METRIC_1608"
mpn = "RC0603FR-0710KL"
manufacturer = "Yageo"
at = { x = 36.0, y = 30.0 }
courtyard = { x_min = -1.6, y_min = -0.9, x_max = 1.6, y_max = 0.9 }

  [[components.pads]]
  number = "1"
  at = { x = -0.8, y = 0.0 }
  size_x_mm = 0.9
  size_y_mm = 0.95
  net = "DISPLAY_RESET_SIGNAL"

  [[components.pads]]
  number = "2"
  at = { x = 0.8, y = 0.0 }
  size_x_mm = 0.9
  size_y_mm = 0.95
"#
    } else {
        ""
    };

    format!(
        r#"[board]
project_name = "owo-route-fixture"
revision = "V3"
width_mm = 52.0
height_mm = 38.0
corner_radius_mm = 1.5
edge_clearance_mm = 0.35
grid_pitch_mm = 0.25
max_pathfinder_iterations = 30

[stackup]
ground_net = "GND"
in2_ground_fill = true

[[stackup.power_zones]]
name = "L3_SYSTEM_3V3_POWER"
net = "SYSTEM_3V3_POWER"
layer = "Inner2Cu"
priority = 1
clearance_mm = 0.20
min_thickness_mm = 0.15
rect = {{ x_min = 12.0, y_min = 2.0, x_max = 50.0, y_max = 36.0 }}

[[keepouts]]
name = "RF_ANTENNA_KEEPOUT"
rect = {{ x_min = 0.0, y_min = 8.0, x_max = 9.5, y_max = 28.0 }}
disallow_tracks = true
disallow_vias = true
disallow_pads = true
disallow_copperpour = true
disallow_footprints = true

[[net_classes]]
name = "POWER_RAIL"
width_mm = 0.30
clearance_mm = 0.15
via_size_mm = 0.60
via_drill_mm = 0.30
stage = 1
allowed_layers = ["FrontCu", "BackCu"]

[[net_classes]]
name = "USB2_90OHM_DIFF"
width_mm = 0.24
clearance_mm = 0.15
via_size_mm = 0.60
via_drill_mm = 0.30
stage = 2
allowed_layers = ["FrontCu"]

[[net_classes]]
name = "LOW_SPEED_IO"
width_mm = 0.18
clearance_mm = 0.15
via_size_mm = 0.60
via_drill_mm = 0.30
stage = 3
allowed_layers = ["FrontCu", "BackCu"]

[[nets]]
name = "GND"
net_class = "POWER_RAIL"
is_power = true
stage = 1

[[nets]]
name = "SYSTEM_3V3_POWER"
net_class = "POWER_RAIL"
is_power = true
stage = 1

[[nets]]
name = "USB2_HOST_DATA_P"
net_class = "USB2_90OHM_DIFF"
stage = 2

[[nets]]
name = "USB2_HOST_DATA_N"
net_class = "USB2_90OHM_DIFF"
stage = 2

[[nets]]
name = "GPIO_STATUS_LED_DATA"
net_class = "LOW_SPEED_IO"
stage = 3

[[nets]]
name = "POGO_DOCK_POWER_ENABLE"
net_class = "LOW_SPEED_IO"
stage = 3

[[diff_pairs]]
name = "USB2_HOST_DIFF"
pos_net = "USB2_HOST_DATA_P"
neg_net = "USB2_HOST_DATA_N"
width_mm = 0.24
gap_mm = 0.15
max_skew_mm = 0.35
layer = "FrontCu"
net_class = "USB2_90OHM_DIFF"

# U1: MCU / Hub source on the left (clear of RF keepout x <= 9.5)
[[components]]
refdes = "U1"
value = "ESP32-S3-FIXTURE"
footprint_name = "MCU_FIXTURE_6P"
mpn = "ESP32-S3-WROOM-1-N16R8"
manufacturer = "Espressif"
at = {{ x = 15.0, y = 14.0 }}
courtyard = {{ x_min = -2.2, y_min = -3.8, x_max = 2.2, y_max = 3.8 }}

  [[components.pads]]
  number = "1"
  at = {{ x = -1.2, y = -2.4 }}
  size_x_mm = 0.9
  size_y_mm = 0.8
  net = "SYSTEM_3V3_POWER"

  [[components.pads]]
  number = "2"
  at = {{ x = -1.2, y = -0.8 }}
  size_x_mm = 0.9
  size_y_mm = 0.8
  net = "GND"

  [[components.pads]]
  number = "3"
  at = {{ x = 1.2, y = -2.4 }}
  size_x_mm = 0.9
  size_y_mm = 0.8
  net = "USB2_HOST_DATA_P"

  [[components.pads]]
  number = "4"
  at = {{ x = 1.2, y = -0.8 }}
  size_x_mm = 0.9
  size_y_mm = 0.8
  net = "USB2_HOST_DATA_N"

  [[components.pads]]
  number = "5"
  at = {{ x = 1.2, y = 0.8 }}
  size_x_mm = 0.9
  size_y_mm = 0.8
  net = "GPIO_STATUS_LED_DATA"

  [[components.pads]]
  number = "6"
  at = {{ x = 1.2, y = 2.4 }}
  size_x_mm = 0.9
  size_y_mm = 0.8
  net = "POGO_DOCK_POWER_ENABLE"

# C1: HF decoupling capacitor right beside U1 power pins
[[components]]
refdes = "C1"
value = "100nF"
footprint_name = "CAPACITOR_0603_100NF"
mpn = "CL10B104KB8NNNC"
manufacturer = "Samsung"
at = {{ x = 15.0, y = 6.0 }}
courtyard = {{ x_min = -1.6, y_min = -0.9, x_max = 1.6, y_max = 0.9 }}

  [[components.pads]]
  number = "1"
  at = {{ x = -0.8, y = 0.0 }}
  size_x_mm = 0.9
  size_y_mm = 0.95
  net = "SYSTEM_3V3_POWER"

  [[components.pads]]
  number = "2"
  at = {{ x = 0.8, y = 0.0 }}
  size_x_mm = 0.9
  size_y_mm = 0.95
  net = "GND"

# C2: Local bulk decoupling capacitor (4.7 uF)
[[components]]
refdes = "C2"
value = "4.7uF"
footprint_name = "CAPACITOR_0603_4UF7"
mpn = "CL10A475KP8NNNC"
manufacturer = "Samsung"
at = {{ x = 22.0, y = 6.0 }}
courtyard = {{ x_min = -1.6, y_min = -0.9, x_max = 1.6, y_max = 0.9 }}

  [[components.pads]]
  number = "1"
  at = {{ x = -0.8, y = 0.0 }}
  size_x_mm = 0.9
  size_y_mm = 0.95
  net = "SYSTEM_3V3_POWER"

  [[components.pads]]
  number = "2"
  at = {{ x = 0.8, y = 0.0 }}
  size_x_mm = 0.9
  size_y_mm = 0.95
  net = "GND"

# J1: Downstream connector on the right with crossing Stage 3 IO pin ordering + off-grid THT pins
[[components]]
refdes = "J1"
value = "CONNECTOR_6P"
footprint_name = "CONNECTOR_FIXTURE_6P"
mpn = "USB4105-GF-A"
manufacturer = "GCT"
at = {{ x = 42.0, y = 16.0 }}
courtyard = {{ x_min = -2.4, y_min = -4.2, x_max = 2.4, y_max = 4.2 }}

  [[components.pads]]
  number = "1"
  at = {{ x = -1.27, y = -2.6 }}
  size_x_mm = 0.9
  size_y_mm = 0.8
  net = "USB2_HOST_DATA_P"

  [[components.pads]]
  number = "2"
  at = {{ x = -1.27, y = -1.0 }}
  size_x_mm = 0.9
  size_y_mm = 0.8
  net = "USB2_HOST_DATA_N"

  # Intentionally swapped vertically vs U1 pads 5 & 6 to force Stage 3 crossing / PathFinder resolution!
  [[components.pads]]
  number = "3"
  at = {{ x = -1.27, y = 0.8 }}
  size_x_mm = 0.9
  size_y_mm = 0.8
  net = "POGO_DOCK_POWER_ENABLE"

  [[components.pads]]
  number = "4"
  at = {{ x = -1.27, y = 2.4 }}
  size_x_mm = 0.9
  size_y_mm = 0.8
  net = "GPIO_STATUS_LED_DATA"

  [[components.pads]]
  number = "5"
  at = {{ x = 1.27, y = -1.5 }}
  size_x_mm = 1.5
  size_y_mm = 1.5
  kind = "thru_hole"
  shape = "circle"
  drill_mm = 0.8
  net = "SYSTEM_3V3_POWER"

  [[components.pads]]
  number = "6"
  at = {{ x = 1.27, y = 1.5 }}
  size_x_mm = 1.5
  size_y_mm = 1.5
  kind = "thru_hole"
  shape = "circle"
  drill_mm = 0.8
  net = "GND"
{extra_component_and_net}"#
    )
}

#[test]
fn schema_validation_rejects_overlapping_courtyards_out_of_bounds_sub_dfm_and_in1_signals()
-> TestResult {
    // 1. Overlapping locked courtyards -> CourtyardOverlap.
    let overlapping = r#"
[board]
project_name = "bad-overlap"
width_mm = 30.0
height_mm = 20.0
edge_clearance_mm = 0.30

[[net_classes]]
name = "DEFAULT"
width_mm = 0.15
clearance_mm = 0.15
via_size_mm = 0.60
via_drill_mm = 0.30
stage = 3

[[components]]
refdes = "R1"
value = "10k"
footprint_name = "SMD_0603_A"
at = { x = 10.0, y = 10.0 }
courtyard = { x_min = -2.0, y_min = -1.0, x_max = 2.0, y_max = 1.0 }
  [[components.pads]]
  number = "1"
  at = { x = -0.8, y = 0.0 }
  size_x_mm = 0.8
  size_y_mm = 0.8

[[components]]
refdes = "R2"
value = "10k"
footprint_name = "SMD_0603_B"
at = { x = 12.5, y = 10.0 }
courtyard = { x_min = -2.0, y_min = -1.0, x_max = 2.0, y_max = 1.0 }
  [[components.pads]]
  number = "1"
  at = { x = 0.8, y = 0.0 }
  size_x_mm = 0.8
  size_y_mm = 0.8
"#;
    let err = LayoutSpec::from_toml_str(overlapping);
    assert!(
        matches!(err, Err(RouteError::CourtyardOverlap { .. })),
        "expected CourtyardOverlap, got {err:?}"
    );

    // 2. Pad out of bounds / violating edge clearance -> PadOutOfBounds.
    let oob = r#"
[board]
project_name = "bad-oob"
width_mm = 20.0
height_mm = 20.0
edge_clearance_mm = 0.30

[[net_classes]]
name = "DEFAULT"
width_mm = 0.15
clearance_mm = 0.15
via_size_mm = 0.60
via_drill_mm = 0.30
stage = 3

[[components]]
refdes = "R1"
value = "10k"
footprint_name = "SMD_0603"
at = { x = 0.5, y = 10.0 }
courtyard = { x_min = -0.4, y_min = -0.4, x_max = 0.4, y_max = 0.4 }
  [[components.pads]]
  number = "1"
  at = { x = -0.2, y = 0.0 }
  size_x_mm = 0.6
  size_y_mm = 0.6
"#;
    let err = LayoutSpec::from_toml_str(oob);
    assert!(
        matches!(err, Err(RouteError::PadOutOfBounds { .. })),
        "expected PadOutOfBounds, got {err:?}"
    );

    // 3. Sub-DFM drill (< 0.30 mm) -> DfmViolation.
    let sub_dfm = r#"
[board]
project_name = "bad-dfm"
width_mm = 30.0
height_mm = 20.0
edge_clearance_mm = 0.30

[[net_classes]]
name = "DEFAULT"
width_mm = 0.15
clearance_mm = 0.15
via_size_mm = 0.50
via_drill_mm = 0.25
stage = 3
"#;
    let err = LayoutSpec::from_toml_str(sub_dfm);
    assert!(
        matches!(err, Err(RouteError::DfmViolation { .. })),
        "expected DfmViolation for 0.25mm drill, got {err:?}"
    );

    // 4. Signal net class trying to route on In1.Cu (L2 GND plane) -> SchemaValidation.
    let bad_in1 = r#"
[board]
project_name = "bad-in1"
width_mm = 30.0
height_mm = 20.0
edge_clearance_mm = 0.30

[[net_classes]]
name = "BAD_SIGNAL"
width_mm = 0.15
clearance_mm = 0.15
via_size_mm = 0.60
via_drill_mm = 0.30
stage = 3
allowed_layers = ["FrontCu", "Inner1Cu"]
"#;
    let err = LayoutSpec::from_toml_str(bad_in1);
    assert!(
        matches!(err, Err(RouteError::SchemaValidation { .. })),
        "expected SchemaValidation rejecting In1.Cu signal routing, got {err:?}"
    );

    Ok(())
}

#[test]
fn multi_stage_routing_enforces_angle_invariant_zero_lint_errors_diff_skew_and_determinism()
-> TestResult {
    let toml_text = multi_stage_fixture_toml(false);

    let run1 = route_layout_toml(&toml_text, None)?;
    let run2 = route_layout_toml(&toml_text, None)?;

    // 1. Angle invariant: min_bend_angle_deg >= 135.0 everywhere.
    let min_angle = run1
        .lockfile
        .metrics
        .min_bend_angle_deg
        .ok_or("expected at least one routed bend angle")?;
    assert!(
        min_angle >= 135.0 - 1e-3,
        "expected min_bend_angle_deg >= 135.0, got {min_angle:.3}"
    );

    // 2. Zero 7-Rule lint errors from owo-cad-core.
    assert!(
        run1.lint_report.passed && run1.lint_report.error_count == 0,
        "expected 0 7-Rule lint errors, got: {:?}",
        run1.lint_report.findings
    );
    let indep_lint = lint_design(&run1.design, &LintConfig::owo_defaults());
    assert!(
        indep_lint.passed && indep_lint.error_count == 0,
        "independent lint_design failed: {:?}",
        indep_lint.findings
    );

    // 3. In1.Cu has ZERO tracks (unbroken L2 GND reference plane).
    assert!(
        run1.design
            .tracks
            .iter()
            .all(|seg| seg.layer != CopperLayer::Inner1Cu),
        "found illegal copper track on In1.Cu"
    );

    // 4. 90 Ohm diff pair skew <= max_skew_mm (0.35 mm) and both legs on F.Cu at 0.24 mm.
    let diff_skew = *run1
        .lockfile
        .metrics
        .diff_pair_skews_mm
        .get("USB2_HOST_DIFF")
        .ok_or("missing USB2_HOST_DIFF skew metric")?;
    assert!(
        diff_skew <= 0.35 + 1e-6,
        "USB2_HOST_DIFF skew {diff_skew:.4} mm exceeded 0.35 mm"
    );
    assert!(run1.lockfile.metrics.max_diff_pair_skew_mm <= 0.35 + 1e-6);
    for diff_net in ["USB2_HOST_DATA_P", "USB2_HOST_DATA_N"] {
        let route = run1
            .lockfile
            .routes
            .get(diff_net)
            .ok_or("missing diff pair net route")?;
        assert_eq!(route.stage, RoutingStage::Stage2);
        assert!(!route.segments.is_empty());
        assert!(
            route
                .segments
                .iter()
                .all(|s| s.layer == CopperLayer::FrontCu)
        );
        assert!(
            route
                .segments
                .iter()
                .all(|s| (s.width_mm - 0.24).abs() <= 1e-6)
        );
    }

    // 5. Byte-identical deterministic layout.lock.json and .kicad_pcb across repeated runs.
    let art1 = emit_routed_artifacts(&run1)?;
    let art2 = emit_routed_artifacts(&run2)?;
    assert_eq!(art1.lockfile_json, art2.lockfile_json);
    assert_eq!(art1.bundle.pcb, art2.bundle.pcb);
    assert_eq!(run1.lockfile.schema_version, LOCKFILE_SCHEMA_VERSION);
    assert_eq!(run1.lockfile.layout_toml_sha256.len(), 64);

    // Round-trip lockfile JSON cleanly.
    let reparsed = LayoutLockfile::from_json_str(&art1.lockfile_json)?;
    assert_eq!(reparsed, run1.lockfile);

    Ok(())
}

#[test]
fn stage1_and_stage2_are_frozen_across_stage3_changes_and_lockfile_replay() -> TestResult {
    let base_toml = multi_stage_fixture_toml(false);
    let base = route_layout_toml(&base_toml, None)?;

    // Modify Stage 3 by adding a brand-new Stage 3 net & resistor pair, replaying base lockfile.
    let updated_toml = multi_stage_fixture_toml(true);
    let replayed = route_layout_toml(&updated_toml, Some(&base.lockfile))?;

    assert!(replayed.lint_report.passed);
    assert!(
        replayed
            .lockfile
            .routes
            .contains_key("DISPLAY_RESET_SIGNAL"),
        "expected new Stage 3 net to be routed"
    );

    // Every unchanged Stage 1 and Stage 2 net must be preserved verbatim!
    for (net_name, base_route) in &base.lockfile.routes {
        if matches!(
            base_route.stage,
            RoutingStage::Stage1 | RoutingStage::Stage2
        ) {
            let replayed_route = replayed
                .lockfile
                .routes
                .get(net_name)
                .ok_or("replayed lockfile missing Stage 1/2 net")?;
            assert_eq!(
                base_route, replayed_route,
                "Stage {:?} net `{net_name}` mutated across Stage 3 change",
                base_route.stage
            );
            assert!(
                replayed.replayed_stage12_nets.contains(net_name),
                "expected `{net_name}` in replayed_stage12_nets"
            );
        }
    }

    Ok(())
}

#[test]
fn all_layer_rf_keepout_forces_clean_detour_with_zero_intrusions() -> TestResult {
    // Keepout wall strictly between R1 (left) and R2 (right) across the center of the board.
    let detour_toml = r#"
[board]
project_name = "owo-rf-detour"
width_mm = 40.0
height_mm = 30.0
edge_clearance_mm = 0.35
grid_pitch_mm = 0.25

[stackup]
ground_net = "GND"
in2_ground_fill = true

[[keepouts]]
name = "RF_CENTER_KEEPOUT"
rect = { x_min = 16.0, y_min = 8.0, x_max = 24.0, y_max = 22.0 }
disallow_tracks = true
disallow_vias = true
disallow_pads = true
disallow_copperpour = true
disallow_footprints = true

[[net_classes]]
name = "POWER_RAIL"
width_mm = 0.25
clearance_mm = 0.15
via_size_mm = 0.60
via_drill_mm = 0.30
stage = 1

[[net_classes]]
name = "LOW_SPEED_IO"
width_mm = 0.20
clearance_mm = 0.15
via_size_mm = 0.60
via_drill_mm = 0.30
stage = 3

[[nets]]
name = "GND"
net_class = "POWER_RAIL"
is_power = true
stage = 1

[[nets]]
name = "AUDIO_AMPLIFIER_ENABLE"
net_class = "LOW_SPEED_IO"
stage = 3

[[components]]
refdes = "R1"
value = "10k"
footprint_name = "SMD_0603"
at = { x = 10.0, y = 15.0 }
courtyard = { x_min = -1.6, y_min = -0.9, x_max = 1.6, y_max = 0.9 }
  [[components.pads]]
  number = "1"
  at = { x = -0.8, y = 0.0 }
  size_x_mm = 0.9
  size_y_mm = 0.95
  net = "GND"
  [[components.pads]]
  number = "2"
  at = { x = 0.8, y = 0.0 }
  size_x_mm = 0.9
  size_y_mm = 0.95
  net = "AUDIO_AMPLIFIER_ENABLE"

[[components]]
refdes = "R2"
value = "10k"
footprint_name = "SMD_0603"
at = { x = 30.0, y = 15.0 }
courtyard = { x_min = -1.6, y_min = -0.9, x_max = 1.6, y_max = 0.9 }
  [[components.pads]]
  number = "1"
  at = { x = -0.8, y = 0.0 }
  size_x_mm = 0.9
  size_y_mm = 0.95
  net = "AUDIO_AMPLIFIER_ENABLE"
  [[components.pads]]
  number = "2"
  at = { x = 0.8, y = 0.0 }
  size_x_mm = 0.9
  size_y_mm = 0.95
  net = "GND"
"#;

    let routed = route_layout_toml(detour_toml, None)?;
    assert!(
        routed.lint_report.passed,
        "expected 0 lint errors on RF keepout detour, got {:?}",
        routed.lint_report.findings
    );

    let keepout_poly = RectMm::new(16.0, 8.0, 24.0, 22.0).to_polygon();
    for seg in &routed.design.tracks {
        assert!(
            !segment_intersects_polygon(seg.start, seg.end, &keepout_poly),
            "track segment on `{}` intruded into RF keepout: {seg:?}",
            seg.net
        );
    }
    for via in &routed.design.vias {
        assert!(
            !point_in_polygon(via.at, &keepout_poly),
            "via on `{}` intruded into RF keepout: {via:?}",
            via.net
        );
    }

    // Verify route actually detoured around Y < 8 or Y > 22.
    let audio_route = routed
        .lockfile
        .routes
        .get("AUDIO_AMPLIFIER_ENABLE")
        .ok_or("missing AUDIO_AMPLIFIER_ENABLE route")?;
    let detoured = audio_route
        .segments
        .iter()
        .any(|s| s.start.y < 8.0 || s.end.y < 8.0 || s.start.y > 22.0 || s.end.y > 22.0);
    assert!(detoured, "expected route to detour around RF keepout wall");
    assert!(
        routed
            .lockfile
            .metrics
            .min_bend_angle_deg
            .is_some_and(|a| a >= 135.0 - 1e-3)
    );

    Ok(())
}

#[test]
fn blocked_pad_fails_closed_with_unroutable_error() -> TestResult {
    // Full-height all-layer keepout barrier splits the board into two disconnected halves.
    let blocked_toml = r#"
[board]
project_name = "owo-blocked-pad"
width_mm = 30.0
height_mm = 20.0
edge_clearance_mm = 0.35
grid_pitch_mm = 0.25

[stackup]
ground_net = "GND"
in2_ground_fill = false

[[keepouts]]
name = "FULL_BARRIER"
rect = { x_min = 13.0, y_min = 0.0, x_max = 17.0, y_max = 20.0 }
disallow_tracks = true
disallow_vias = true
disallow_pads = true
disallow_copperpour = true
disallow_footprints = true

[[net_classes]]
name = "LOW_SPEED_IO"
width_mm = 0.20
clearance_mm = 0.15
via_size_mm = 0.60
via_drill_mm = 0.30
stage = 3

[[nets]]
name = "BLOCKED_SIGNAL_NET"
net_class = "LOW_SPEED_IO"
stage = 3

[[components]]
refdes = "R1"
value = "10k"
footprint_name = "SMD_0603"
at = { x = 6.0, y = 10.0 }
courtyard = { x_min = -1.6, y_min = -0.9, x_max = 1.6, y_max = 0.9 }
  [[components.pads]]
  number = "1"
  at = { x = 0.0, y = 0.0 }
  size_x_mm = 0.9
  size_y_mm = 0.95
  net = "BLOCKED_SIGNAL_NET"

[[components]]
refdes = "R2"
value = "10k"
footprint_name = "SMD_0603"
at = { x = 24.0, y = 10.0 }
courtyard = { x_min = -1.6, y_min = -0.9, x_max = 1.6, y_max = 0.9 }
  [[components.pads]]
  number = "1"
  at = { x = 0.0, y = 0.0 }
  size_x_mm = 0.9
  size_y_mm = 0.95
  net = "BLOCKED_SIGNAL_NET"
"#;

    let result = route_layout_toml(blocked_toml, None);
    assert!(
        matches!(
            result,
            Err(RouteError::Unroutable {
                ref net,
                stage: RoutingStage::Stage3,
                ..
            }) if net == "BLOCKED_SIGNAL_NET"
        ),
        "expected RouteError::Unroutable for BLOCKED_SIGNAL_NET, got {result:?}"
    );

    Ok(())
}

#[test]
fn asymmetric_diff_pair_triggers_45deg_trombone_skew_matching_under_budget() -> TestResult {
    // Stagger P and N pads along X at J1 by 2.0 mm so raw coupled length differs by ~2.0 mm,
    // requiring active 45-degree octilinear trombone tuning to meet max_skew_mm = 0.25 mm.
    let asym_toml = r#"
[board]
project_name = "owo-diff-trombone"
width_mm = 46.0
height_mm = 26.0
edge_clearance_mm = 0.35
grid_pitch_mm = 0.25

[stackup]
ground_net = "GND"
in2_ground_fill = true

[[net_classes]]
name = "POWER_RAIL"
width_mm = 0.25
clearance_mm = 0.15
via_size_mm = 0.60
via_drill_mm = 0.30
stage = 1

[[net_classes]]
name = "USB2_90OHM_DIFF"
width_mm = 0.24
clearance_mm = 0.15
via_size_mm = 0.60
via_drill_mm = 0.30
stage = 2
allowed_layers = ["FrontCu"]

[[nets]]
name = "GND"
net_class = "POWER_RAIL"
is_power = true
stage = 1

[[nets]]
name = "USB2_HOST_DATA_P"
net_class = "USB2_90OHM_DIFF"
stage = 2

[[nets]]
name = "USB2_HOST_DATA_N"
net_class = "USB2_90OHM_DIFF"
stage = 2

[[diff_pairs]]
name = "USB2_ASYM_DIFF"
pos_net = "USB2_HOST_DATA_P"
neg_net = "USB2_HOST_DATA_N"
width_mm = 0.24
gap_mm = 0.15
max_skew_mm = 0.25
layer = "FrontCu"
net_class = "USB2_90OHM_DIFF"

[[components]]
refdes = "U1"
value = "HUB_TX"
footprint_name = "HUB_TX_2P"
at = { x = 8.0, y = 13.0 }
courtyard = { x_min = -1.6, y_min = -2.2, x_max = 1.6, y_max = 2.2 }
  [[components.pads]]
  number = "1"
  at = { x = 0.8, y = -0.8 }
  size_x_mm = 0.9
  size_y_mm = 0.8
  net = "USB2_HOST_DATA_P"
  [[components.pads]]
  number = "2"
  at = { x = 0.8, y = 0.8 }
  size_x_mm = 0.9
  size_y_mm = 0.8
  net = "USB2_HOST_DATA_N"

[[components]]
refdes = "J1"
value = "USB_RX"
footprint_name = "USB_RX_2P"
at = { x = 36.0, y = 13.0 }
courtyard = { x_min = -2.4, y_min = -2.2, x_max = 2.4, y_max = 2.2 }
  [[components.pads]]
  number = "1"
  at = { x = -1.5, y = -0.8 }
  size_x_mm = 0.9
  size_y_mm = 0.8
  net = "USB2_HOST_DATA_P"
  [[components.pads]]
  number = "2"
  at = { x = 0.5, y = 0.8 }
  size_x_mm = 0.9
  size_y_mm = 0.8
  net = "USB2_HOST_DATA_N"
"#;

    let routed = route_layout_toml(asym_toml, None)?;
    assert!(
        routed.lint_report.passed,
        "expected 0 7-Rule lint errors after trombone tuning: {:?}",
        routed.lint_report.findings
    );
    let skew = *routed
        .lockfile
        .metrics
        .diff_pair_skews_mm
        .get("USB2_ASYM_DIFF")
        .ok_or("missing USB2_ASYM_DIFF skew metric")?;
    assert!(
        skew <= 0.25 + 1e-6,
        "expected trombone-matched skew <= 0.25 mm, got {skew:.4} mm"
    );
    let min_angle = routed
        .lockfile
        .metrics
        .min_bend_angle_deg
        .ok_or("expected trombone bends to record min_bend_angle_deg")?;
    assert!(
        min_angle >= 135.0 - 1e-3,
        "expected trombone min_bend_angle_deg >= 135.0, got {min_angle:.3}"
    );
    // Confirm the shorter P leg received trombone segments (> 3 segments vs un-tuned 3).
    let p_segs = &routed.lockfile.routes["USB2_HOST_DATA_P"].segments;
    assert!(
        p_segs.len() >= 5,
        "expected 45-degree trombone bump to add segments to shorter P leg, got {} segments",
        p_segs.len()
    );

    Ok(())
}

#[test]
fn schema_validation_rejects_unknown_fields_nan_bad_names_and_footprint_mismatch() -> TestResult {
    // 1. Unknown TOML field typo fails closed (`deny_unknown_fields`).
    let typo_toml = r#"
[board]
project_name = "bad-typo"
width_mm = 30.0
height_mm = 20.0
edge_clearence_mm = 0.35
"#;
    assert!(matches!(
        LayoutSpec::from_toml_str(typo_toml),
        Err(RouteError::TomlParse { .. })
    ));

    // 2. Path traversal in project_name fails closed.
    let bad_name = r#"
[board]
project_name = "../escape"
width_mm = 30.0
height_mm = 20.0
"#;
    assert!(matches!(
        LayoutSpec::from_toml_str(bad_name),
        Err(RouteError::SchemaValidation { .. })
    ));

    // 3. NaN courtyard fails closed.
    let nan_courtyard = r#"
[board]
project_name = "bad-nan"
width_mm = 30.0
height_mm = 20.0

[[components]]
refdes = "R1"
value = "10k"
footprint_name = "SMD_0603"
at = { x = 10.0, y = 10.0 }
courtyard = { x_min = nan, y_min = -1.0, x_max = 1.0, y_max = 1.0 }
  [[components.pads]]
  number = "1"
  at = { x = 0.0, y = 0.0 }
  size_x_mm = 0.8
  size_y_mm = 0.8
"#;
    assert!(matches!(
        LayoutSpec::from_toml_str(nan_courtyard),
        Err(RouteError::SchemaValidation { .. })
    ));

    // 4. Conflicting pad geometry on two components sharing footprint_name fails closed.
    let mismatch_fp = r#"
[board]
project_name = "bad-fp-mismatch"
width_mm = 30.0
height_mm = 20.0

[[components]]
refdes = "R1"
value = "10k"
footprint_name = "SHARED_FP"
at = { x = 8.0, y = 10.0 }
courtyard = { x_min = -1.5, y_min = -0.8, x_max = 1.5, y_max = 0.8 }
  [[components.pads]]
  number = "1"
  at = { x = -0.8, y = 0.0 }
  size_x_mm = 0.8
  size_y_mm = 0.8

[[components]]
refdes = "R2"
value = "10k"
footprint_name = "SHARED_FP"
at = { x = 20.0, y = 10.0 }
courtyard = { x_min = -1.5, y_min = -0.8, x_max = 1.5, y_max = 0.8 }
  [[components.pads]]
  number = "1"
  at = { x = 0.8, y = 0.0 }
  size_x_mm = 0.8
  size_y_mm = 0.8
"#;
    assert!(matches!(
        LayoutSpec::from_toml_str(mismatch_fp),
        Err(RouteError::SchemaValidation { .. })
    ));

    // 5. Excessively huge board fails grid bound check fail-closed.
    let huge_board = r#"
[board]
project_name = "huge-board"
width_mm = 900.0
height_mm = 900.0
"#;
    assert!(matches!(
        LayoutSpec::from_toml_str(huge_board),
        Err(RouteError::SchemaValidation { .. })
    ));

    Ok(())
}

#[test]
fn lockfile_replay_invalidates_changed_stage1_net_while_preserving_unaffected_stage2() -> TestResult
{
    let base_toml = multi_stage_fixture_toml(false);
    let base = route_layout_toml(&base_toml, None)?;

    // Widen POWER_RAIL from 0.30 mm to 0.35 mm while leaving Stage 2 diff pair untouched.
    let widened_power = base_toml.replace("width_mm = 0.30", "width_mm = 0.35");
    let replayed = route_layout_toml(&widened_power, Some(&base.lockfile))?;

    assert!(replayed.lint_report.passed);
    assert!(
        !replayed.replayed_stage12_nets.contains("GND")
            && !replayed.replayed_stage12_nets.contains("SYSTEM_3V3_POWER"),
        "expected widened Stage 1 power nets to re-route rather than replay stale 0.30 mm tracks"
    );
    assert!(
        replayed.replayed_stage12_nets.contains("USB2_HOST_DATA_P")
            && replayed.replayed_stage12_nets.contains("USB2_HOST_DATA_N"),
        "expected unaffected Stage 2 diff pair to still replay verbatim"
    );
    assert_eq!(
        replayed.lockfile.routes["USB2_HOST_DATA_P"],
        base.lockfile.routes["USB2_HOST_DATA_P"]
    );
    assert!(
        replayed.lockfile.routes["GND"]
            .segments
            .iter()
            .all(|s| (s.width_mm - 0.35).abs() <= 1e-6),
        "expected re-routed GND segments to adopt updated 0.35 mm width"
    );

    Ok(())
}

#[test]
fn polygon_power_zone_clips_keepout_and_stage2_bus_records_skew_metrics() -> TestResult {
    let bus_and_poly_toml = r#"
[board]
project_name = "owo-bus-and-poly-zone"
width_mm = 46.0
height_mm = 30.0
edge_clearance_mm = 0.35
grid_pitch_mm = 0.25

[stackup]
ground_net = "GND"
in2_ground_fill = true

# Explicit polygon power zone intentionally overlapping the RF keepout: must be clipped cleanly.
[[stackup.power_zones]]
name = "L3_POLY_POWER"
net = "SYSTEM_3V3_POWER"
layer = "Inner2Cu"
priority = 1
polygon = [
  { x = 2.0, y = 2.0 },
  { x = 44.0, y = 2.0 },
  { x = 44.0, y = 28.0 },
  { x = 2.0, y = 28.0 },
]

[[keepouts]]
name = "RF_ANTENNA_KEEPOUT"
rect = { x_min = 0.0, y_min = 8.0, x_max = 9.5, y_max = 22.0 }
disallow_tracks = true
disallow_vias = true
disallow_pads = true
disallow_copperpour = true
disallow_footprints = true

[[net_classes]]
name = "POWER_RAIL"
width_mm = 0.25
clearance_mm = 0.15
via_size_mm = 0.60
via_drill_mm = 0.30
stage = 1

[[net_classes]]
name = "QSPI_BUS"
width_mm = 0.16
clearance_mm = 0.15
via_size_mm = 0.60
via_drill_mm = 0.30
stage = 2
allowed_layers = ["FrontCu", "BackCu"]

[[nets]]
name = "GND"
net_class = "POWER_RAIL"
is_power = true
stage = 1

[[nets]]
name = "SYSTEM_3V3_POWER"
net_class = "POWER_RAIL"
is_power = true
stage = 1

[[nets]]
name = "DISPLAY_QSPI_CLOCK"
net_class = "QSPI_BUS"
stage = 2

[[nets]]
name = "DISPLAY_QSPI_DATA0"
net_class = "QSPI_BUS"
stage = 2

[[buses]]
name = "DISPLAY_QSPI_BUS"
nets = ["DISPLAY_QSPI_CLOCK", "DISPLAY_QSPI_DATA0"]
max_skew_mm = 0.60
stage = 2

[[components]]
refdes = "U1"
value = "MCU_QSPI"
footprint_name = "QSPI_END_2P"
at = { x = 15.0, y = 15.0 }
courtyard = { x_min = -1.6, y_min = -2.2, x_max = 1.6, y_max = 2.2 }
  [[components.pads]]
  number = "1"
  at = { x = 0.8, y = -0.8 }
  size_x_mm = 0.8
  size_y_mm = 0.8
  net = "DISPLAY_QSPI_CLOCK"
  [[components.pads]]
  number = "2"
  at = { x = 0.8, y = 0.8 }
  size_x_mm = 0.8
  size_y_mm = 0.8
  net = "DISPLAY_QSPI_DATA0"

[[components]]
refdes = "J1"
value = "DISP_CONN"
footprint_name = "QSPI_END_2P"
at = { x = 36.0, y = 15.0 }
courtyard = { x_min = -1.6, y_min = -2.2, x_max = 1.6, y_max = 2.2 }
  [[components.pads]]
  number = "1"
  at = { x = 0.8, y = -0.8 }
  size_x_mm = 0.8
  size_y_mm = 0.8
  net = "DISPLAY_QSPI_CLOCK"
  [[components.pads]]
  number = "2"
  at = { x = 0.8, y = 0.8 }
  size_x_mm = 0.8
  size_y_mm = 0.8
  net = "DISPLAY_QSPI_DATA0"
"#;

    let routed = route_layout_toml(bus_and_poly_toml, None)?;
    assert!(
        routed.lint_report.passed,
        "expected clipped polygon power zone & QSPI bus to pass 7-Rule lint: {:?}",
        routed.lint_report.findings
    );
    let bus_skew = *routed
        .lockfile
        .metrics
        .bus_skews_mm
        .get("DISPLAY_QSPI_BUS")
        .ok_or("missing DISPLAY_QSPI_BUS skew metric")?;
    assert!(
        bus_skew <= 0.60 + 1e-6,
        "expected DISPLAY_QSPI_BUS skew <= 0.60 mm, got {bus_skew:.4} mm"
    );

    Ok(())
}

#[test]
fn diff_pair_impossible_skew_budget_fails_closed_with_skew_exceeded() -> TestResult {
    // Keepout bars immediately above P and below N leave only a narrow corridor with zero room
    // for trombone meandering, so a 3.5 mm pad stagger cannot meet max_skew_mm = 0.05 mm.
    let tight_toml = r#"
[board]
project_name = "owo-diff-skew-fail"
width_mm = 22.0
height_mm = 8.0
edge_clearance_mm = 0.35
grid_pitch_mm = 0.25

[stackup]
ground_net = "GND"
in2_ground_fill = false

[[keepouts]]
name = "TOP_CORRIDOR_WALL"
rect = { x_min = 6.5, y_min = 0.0, x_max = 12.5, y_max = 3.2 }
disallow_tracks = true
disallow_vias = true
disallow_pads = true
disallow_copperpour = true
disallow_footprints = true

[[keepouts]]
name = "BOTTOM_CORRIDOR_WALL"
rect = { x_min = 6.5, y_min = 4.8, x_max = 12.5, y_max = 8.0 }
disallow_tracks = true
disallow_vias = true
disallow_pads = true
disallow_copperpour = true
disallow_footprints = true

[[net_classes]]
name = "USB2_90OHM_DIFF"
width_mm = 0.24
clearance_mm = 0.15
via_size_mm = 0.60
via_drill_mm = 0.30
stage = 2
allowed_layers = ["FrontCu"]

[[nets]]
name = "USB2_HOST_DATA_P"
net_class = "USB2_90OHM_DIFF"
stage = 2

[[nets]]
name = "USB2_HOST_DATA_N"
net_class = "USB2_90OHM_DIFF"
stage = 2

[[diff_pairs]]
name = "USB2_IMPOSSIBLE"
pos_net = "USB2_HOST_DATA_P"
neg_net = "USB2_HOST_DATA_N"
width_mm = 0.24
gap_mm = 0.15
max_skew_mm = 0.05
layer = "FrontCu"
net_class = "USB2_90OHM_DIFF"

[[components]]
refdes = "U1"
value = "TX"
footprint_name = "TX_2P"
at = { x = 4.0, y = 4.0 }
courtyard = { x_min = -1.5, y_min = -1.8, x_max = 1.5, y_max = 1.8 }
  [[components.pads]]
  number = "1"
  at = { x = 0.5, y = -0.8 }
  size_x_mm = 0.8
  size_y_mm = 0.8
  net = "USB2_HOST_DATA_P"
  [[components.pads]]
  number = "2"
  at = { x = 0.5, y = 0.8 }
  size_x_mm = 0.8
  size_y_mm = 0.8
  net = "USB2_HOST_DATA_N"

[[components]]
refdes = "J1"
value = "RX"
footprint_name = "RX_2P"
at = { x = 16.0, y = 4.0 }
courtyard = { x_min = -2.8, y_min = -1.8, x_max = 2.8, y_max = 1.8 }
  [[components.pads]]
  number = "1"
  at = { x = -2.0, y = -0.8 }
  size_x_mm = 0.8
  size_y_mm = 0.8
  net = "USB2_HOST_DATA_P"
  [[components.pads]]
  number = "2"
  at = { x = 1.5, y = 0.8 }
  size_x_mm = 0.8
  size_y_mm = 0.8
  net = "USB2_HOST_DATA_N"
"#;

    let result = route_layout_toml(tight_toml, None);
    assert!(
        matches!(
            result,
            Err(RouteError::DiffPairSkewExceeded { ref pair_name, .. }) if pair_name == "USB2_IMPOSSIBLE"
        ),
        "expected RouteError::DiffPairSkewExceeded, got {result:?}"
    );

    Ok(())
}

//! Live `kicad-cli 10.0.8` DRC integration test for `owo-route` (`#[ignore]` in headless CI;
//! run locally with `OWO_RUN_LIVE_KICAD_TESTS=1 cargo test -p owo-route --locked -- --ignored --nocapture`).

use std::error::Error;
use std::fs;
use std::path::PathBuf;

use owo_cad_fs::{StagedTempDir, resolve_staging_root};
use owo_kicad_compiler::{KicadRunner, KicadRunnerConfig};
use owo_route::{route_layout_toml, write_routed_project};

/// Shared result alias enforcing zero `unwrap`/`expect` in tests (`RULE-025`).
type TestResult = Result<(), Box<dyn Error>>;

/// Returns the `hardware/cad-mcp` workspace root derived from `CARGO_MANIFEST_DIR`.
fn workspace_root() -> Result<PathBuf, Box<dyn Error>> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let root = manifest_dir
        .ancestors()
        .nth(2)
        .ok_or("CARGO_MANIFEST_DIR missing workspace root ancestor")?;
    Ok(root.to_path_buf())
}

#[test]
#[ignore = "Requires local kicad-cli 10.0.8; run with OWO_RUN_LIVE_KICAD_TESTS=1 cargo test -p owo-route --locked -- --ignored --nocapture"]
fn live_kicad_cli_10_0_8_drc_on_routed_multistage_four_layer_board() -> TestResult {
    if std::env::var("OWO_RUN_LIVE_KICAD_TESTS").as_deref() != Ok("1") {
        return Ok(());
    }

    let layout_toml = r#"
[board]
project_name = "owo-route-live-drc"
revision = "V3-LIVE"
width_mm = 54.0
height_mm = 38.0
corner_radius_mm = 0.0
edge_clearance_mm = 0.35
grid_pitch_mm = 0.25
max_pathfinder_iterations = 35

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
rect = { x_min = 12.0, y_min = 2.0, x_max = 52.0, y_max = 36.0 }

[[keepouts]]
name = "RF_ANTENNA_KEEPOUT"
rect = { x_min = 0.0, y_min = 8.0, x_max = 9.5, y_max = 28.0 }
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

[[nets]]
name = "AUDIO_AMPLIFIER_ENABLE"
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

[[components]]
refdes = "U1"
value = "ESP32-S3-FIXTURE"
footprint_name = "MCU_LIVE_7P"
mpn = "ESP32-S3-WROOM-1-N16R8"
manufacturer = "Espressif"
at = { x = 16.0, y = 16.0 }
courtyard = { x_min = -2.4, y_min = -4.6, x_max = 2.4, y_max = 4.6 }

  [[components.pads]]
  number = "1"
  at = { x = -1.4, y = -3.0 }
  size_x_mm = 0.9
  size_y_mm = 0.8
  net = "SYSTEM_3V3_POWER"

  [[components.pads]]
  number = "2"
  at = { x = -1.4, y = -1.0 }
  size_x_mm = 0.9
  size_y_mm = 0.8
  net = "GND"

  [[components.pads]]
  number = "3"
  at = { x = 1.4, y = -3.0 }
  size_x_mm = 0.9
  size_y_mm = 0.8
  net = "USB2_HOST_DATA_P"

  [[components.pads]]
  number = "4"
  at = { x = 1.4, y = -1.2 }
  size_x_mm = 0.9
  size_y_mm = 0.8
  net = "USB2_HOST_DATA_N"

  [[components.pads]]
  number = "5"
  at = { x = 1.4, y = 0.6 }
  size_x_mm = 0.9
  size_y_mm = 0.8
  net = "GPIO_STATUS_LED_DATA"

  [[components.pads]]
  number = "6"
  at = { x = 1.4, y = 2.2 }
  size_x_mm = 0.9
  size_y_mm = 0.8
  net = "POGO_DOCK_POWER_ENABLE"

  [[components.pads]]
  number = "7"
  at = { x = 1.4, y = 3.8 }
  size_x_mm = 0.9
  size_y_mm = 0.8
  net = "AUDIO_AMPLIFIER_ENABLE"

[[components]]
refdes = "C1"
value = "100nF"
footprint_name = "CAPACITOR_0603_100NF"
mpn = "CL10B104KB8NNNC"
manufacturer = "Samsung"
at = { x = 16.0, y = 6.0 }
courtyard = { x_min = -1.6, y_min = -0.9, x_max = 1.6, y_max = 0.9 }

  [[components.pads]]
  number = "1"
  at = { x = -0.8, y = 0.0 }
  size_x_mm = 0.9
  size_y_mm = 0.95
  net = "SYSTEM_3V3_POWER"

  [[components.pads]]
  number = "2"
  at = { x = 0.8, y = 0.0 }
  size_x_mm = 0.9
  size_y_mm = 0.95
  net = "GND"

[[components]]
refdes = "C2"
value = "4.7uF"
footprint_name = "CAPACITOR_0603_4UF7"
mpn = "CL10A475KP8NNNC"
manufacturer = "Samsung"
at = { x = 24.0, y = 6.0 }
courtyard = { x_min = -1.6, y_min = -0.9, x_max = 1.6, y_max = 0.9 }

  [[components.pads]]
  number = "1"
  at = { x = -0.8, y = 0.0 }
  size_x_mm = 0.9
  size_y_mm = 0.95
  net = "SYSTEM_3V3_POWER"

  [[components.pads]]
  number = "2"
  at = { x = 0.8, y = 0.0 }
  size_x_mm = 0.9
  size_y_mm = 0.95
  net = "GND"

[[components]]
refdes = "J1"
value = "CONNECTOR_7P"
footprint_name = "CONNECTOR_LIVE_7P"
mpn = "USB4105-GF-A"
manufacturer = "GCT"
at = { x = 44.0, y = 18.0 }
courtyard = { x_min = -2.6, y_min = -4.8, x_max = 2.6, y_max = 4.8 }

  [[components.pads]]
  number = "1"
  at = { x = -1.27, y = -3.2 }
  size_x_mm = 0.9
  size_y_mm = 0.8
  net = "USB2_HOST_DATA_P"

  [[components.pads]]
  number = "2"
  at = { x = -1.27, y = -1.4 }
  size_x_mm = 0.9
  size_y_mm = 0.8
  net = "USB2_HOST_DATA_N"

  [[components.pads]]
  number = "3"
  at = { x = -1.27, y = 0.4 }
  size_x_mm = 0.9
  size_y_mm = 0.8
  net = "AUDIO_AMPLIFIER_ENABLE"

  [[components.pads]]
  number = "4"
  at = { x = -1.27, y = 2.0 }
  size_x_mm = 0.9
  size_y_mm = 0.8
  net = "POGO_DOCK_POWER_ENABLE"

  [[components.pads]]
  number = "5"
  at = { x = -1.27, y = 3.6 }
  size_x_mm = 0.9
  size_y_mm = 0.8
  net = "GPIO_STATUS_LED_DATA"

  [[components.pads]]
  number = "6"
  at = { x = 1.4, y = -1.8 }
  size_x_mm = 1.5
  size_y_mm = 1.5
  kind = "thru_hole"
  shape = "circle"
  drill_mm = 0.8
  net = "SYSTEM_3V3_POWER"

  [[components.pads]]
  number = "7"
  at = { x = 1.4, y = 1.8 }
  size_x_mm = 1.5
  size_y_mm = 1.5
  kind = "thru_hole"
  shape = "circle"
  drill_mm = 0.8
  net = "GND"
"#;

    let routed = route_layout_toml(layout_toml, None)?;
    assert!(
        routed.lint_report.passed,
        "expected 0 7-Rule lint errors before kicad-cli DRC: {:?}",
        routed.lint_report.findings
    );

    let ws_root = workspace_root()?;
    let staging_root = resolve_staging_root(&ws_root)?;
    let staged = StagedTempDir::create(&staging_root, "owo-route-live-drc")?;
    let project_dir = staged.path().join("project");
    let paths = write_routed_project(&routed, &project_dir)?;

    let runner = KicadRunner::discover(KicadRunnerConfig::for_workspace(&ws_root))?;
    let version = runner
        .version()
        .ok_or("discover() must populate verified KiCad version")?;
    assert_eq!(version.major, 10);

    let drc = runner.run_pcb_drc(&paths.pcb_path, true)?;
    let non_excluded_violations: Vec<_> = drc
        .report
        .violations
        .iter()
        .filter(|v| !v.excluded && v.severity.eq_ignore_ascii_case("error"))
        .collect();
    let non_excluded_parity: Vec<_> = drc
        .report
        .schematic_parity
        .iter()
        .filter(|v| !v.excluded && v.severity.eq_ignore_ascii_case("error"))
        .collect();
    assert_eq!(
        non_excluded_violations.len(),
        0,
        "expected 0 DRC violations, got: {non_excluded_violations:?}"
    );
    assert_eq!(
        drc.report.unconnected_count(),
        0,
        "expected 0 unconnected items, got: {:?}",
        drc.report.unconnected_items
    );
    assert_eq!(
        non_excluded_parity.len(),
        0,
        "expected 0 schematic parity errors, got: {non_excluded_parity:?}"
    );
    assert!(drc.report.is_clean());
    assert!(
        drc.refilled_board.is_some(),
        "expected RefilledBoard witness after --refill-zones --save-board"
    );

    let saved_pcb = fs::read_to_string(&paths.pcb_path)?;
    assert!(
        saved_pcb.contains("filled_polygon"),
        "expected kicad-cli --refill-zones --save-board to populate filled_polygon"
    );

    println!(
        "LIVE kicad-cli {} DRC PASS: errors=0, unconnected=0, parity=0, min_angle={:?}, max_diff_skew={:.4}mm, pathfinder_iters={}, tracks={}, vias={}",
        version.raw,
        routed.lockfile.metrics.min_bend_angle_deg,
        routed.lockfile.metrics.max_diff_pair_skew_mm,
        routed.lockfile.metrics.iterations,
        routed.design.tracks.len(),
        routed.design.vias.len(),
    );

    Ok(())
}

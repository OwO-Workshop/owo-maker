//! TDD integration tests covering positive and negative cases for all 11 `connectivity-tests.toml` rule families.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::path::PathBuf;

use owo_cad_core::connectivity::{
    evaluate_connectivity_design, evaluate_connectivity_with_base_dir, parse_connectivity_suite,
};
use owo_cad_core::error::CadCoreError;
use owo_cad_core::ir::{ComponentInstance, CopperLayer, OWO_CUSTOM_LIBRARY_NAME};
use owo_cad_core::units::PointMm;

type TestResult = Result<(), Box<dyn Error>>;

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
}

#[test]
fn all_11_connectivity_rule_kinds_pass_on_compliant_design() -> TestResult {
    let design = common::build_compliant_design();
    let netlist = design.to_netlist_snapshot()?;

    let toml_spec = r#"
schema_version = 1
board = "OwO-Synthetic-Board"

[[rules]]
id = "r01_pin_assert_exact"
kind = "pin_assert"
description = "MCU pin 3 drives DISPLAY_QSPI_CLOCK"
refdes = "U1"
pin = "3"
expected_net = "DISPLAY_QSPI_CLOCK"

[[rules]]
id = "r01b_pin_assert_same_net"
kind = "pin_assert"
description = "USB connector pin 3 and ESD pin 1 share host D+ net"
same_net = [
  { refdes = "J1", pin = "3" },
  { refdes = "U2", pin = "1" }
]

[[rules]]
id = "r02_series_chain_qspi"
kind = "series_chain"
description = "QSPI clock passes through 33R series damping resistor R1"
start_net = "DISPLAY_QSPI_CLOCK"
end_net = "DISPLAY_QSPI_CLOCK_DAMPED"
steps = [
  { refdes = "R1", deviceset = "RESISTOR_0603_33R", value = "33R" }
]

[[rules]]
id = "r03_no_connect_gpio35_37"
kind = "no_connect"
description = "ESP32-S3 OPI PSRAM pins GPIO35-37 strictly NC"
refdes = "U1"
pins = ["7", "8", "9"]
require_explicit_marker = true

[[rules]]
id = "r04_forbidden_hall_sensor"
kind = "forbidden"
description = "Zero Hall sensor per ADR-0012"
mpns = ["DRV5032FADBZR"]
devicesets = ["TI_DRV5032_HALL_SENSOR"]
nets = ["LEGACY_HALL_DETECT_N"]

[[rules]]
id = "r05_net_rule_dangling_and_pullup"
kind = "net_rule"
description = "Display CS has >=2 fanout and 10k pull-up to SYSTEM_3V3"
net = "DISPLAY_QSPI_CHIP_SELECT_N"
min_fanout = 2
max_fanout = 4
forbid_dangling = true
required_pull_to_net = "SYSTEM_3V3"
pull_resistor_ohms = 10000.0

[[rules]]
id = "r06_power_rail_vbus_ceiling"
kind = "power_rail"
description = "Unswitched VBUS capacitance <= 10 uF with bulk+HF decoupling and connected power pins"
net = "USB_HOST_5V_VBUS"
ground_net = "GND"
max_capacitance_uf = 10.0
require_local_bulk_and_hf = true
forbid_floating_power_pins = true
required_connected_pins = [{ refdes = "U1", pin = "5" }]

[[rules]]
id = "r07_two_terminal_pogo_id"
kind = "two_terminal"
description = "POGO_DOCK_ID 10k resistor to GND"
net_a = "POGO_DOCK_ID_ADC"
net_b = "GND"
expected_deviceset = "RESISTOR_0603_10K"
expected_ohms = 10000.0
min_count = 1

[[rules]]
id = "r08_voltage_divider_pogo_id"
kind = "voltage_divider"
description = "ADR-0012 10k/10k resistive divider inside 1.35-1.95V window"
top_net = "SYSTEM_3V3"
tap_net = "POGO_DOCK_ID_ADC"
bottom_net = "GND"
input_voltage_v = 3.3
input_tolerance_pct = 2.0
resistor_tolerance_pct = 1.0
min_v = 1.35
max_v = 1.95

[[rules]]
id = "r08b_voltage_divider_pr1_no_cap"
kind = "voltage_divider"
description = "330k/100k priority divider with zero tap capacitor"
top_net = "USB_HOST_5V_VBUS"
tap_net = "POWER_MUX_PRIORITY_TAP"
bottom_net = "GND"
input_voltage_v = 5.0
resistor_tolerance_pct = 1.0
min_v = 1.05
max_v = 1.25
forbid_cap_on_tap = true

[[rules]]
id = "r09_diff_pair_usb_host"
kind = "diff_pair"
description = "USB host D+/D- unbroken through USBLC6 ESD array U2 with zero stubs"
source_pos = { refdes = "J1", pin = "3" }
source_neg = { refdes = "J1", pin = "4" }
target_pos = { refdes = "U1", pin = "10" }
target_neg = { refdes = "U1", pin = "11" }
allowed_series_refdes = ["U2"]
forbid_single_ended_stubs = true

[[rules]]
id = "r10_firmware_c_header"
kind = "firmware_pin_lock"
description = "ESP32-S3 C header macro pin parity"
format = "c_header"
source_path = "sample_pins.h"
mcu_refdes = "U1"
pin_prefix = "GPIO"
[rules.expected_macro_nets]
OWO_PIN_DISPLAY_QSPI_CLK = "DISPLAY_QSPI_CLOCK"
OWO_PIN_DISPLAY_QSPI_CS = "DISPLAY_QSPI_CHIP_SELECT_N"
OWO_PIN_AUDIO_AMP_EN = "AUDIO_AMPLIFIER_ENABLE"
OWO_PIN_POGO_DOCK_ID_ADC = "POGO_DOCK_ID_ADC"

[[rules]]
id = "r10b_firmware_qmk_json"
kind = "firmware_pin_lock"
description = "QMK keyboard.json pin parity"
format = "qmk_keyboard_json"
source_path = "sample_keyboard.json"
mcu_refdes = "U1"
pin_prefix = ""
[rules.expected_macro_nets]
"matrix_pins.direct[0][0]" = "KEY_SWITCH_LEFT_INPUT"
"matrix_pins.direct[0][1]" = "KEY_SWITCH_MIDDLE_INPUT"
"matrix_pins.direct[0][2]" = "KEY_SWITCH_RIGHT_INPUT"
"ws2812.pin" = "AMBIENT_RGB_DATA_LINE"

[[rules]]
id = "r11_bom_consolidation"
kind = "bom_consolidation"
description = "Passive R/C/L ceilings and 100% OwO-Custom-Parts purity"
max_resistor_skus = 14
max_capacitor_skus = 8
max_inductor_skus = 1
max_total_passive_skus = 23
required_library = "OwO-Custom-Parts"
"#;

    let suite = parse_connectivity_suite(toml_spec)?;
    let report = evaluate_connectivity_with_base_dir(&suite, &netlist, Some(&fixtures_dir()))?;
    assert!(
        report.passed,
        "expected all 11 rule families to pass; failures: {:?}",
        report
            .results
            .iter()
            .filter(|r| !r.passed)
            .collect::<Vec<_>>()
    );
    assert_eq!(report.total_rules, 14);
    assert_eq!(report.failed_rules, 0);
    Ok(())
}

#[test]
fn negative_pin_assert_series_chain_no_connect_and_forbidden() -> TestResult {
    let mut design = common::build_compliant_design();
    if let Some(u1) = design.components.get_mut("U1") {
        u1.no_connect_pins.remove("7");
        u1.pin_nets.insert("7".to_owned(), "GND".to_owned());
    }
    design.components.insert(
        "U99".to_owned(),
        ComponentInstance {
            refdes: "U99".to_owned(),
            library: OWO_CUSTOM_LIBRARY_NAME.to_owned(),
            symbol_name: "TI_DRV5032_HALL_SENSOR".to_owned(),
            footprint_library: OWO_CUSTOM_LIBRARY_NAME.to_owned(),
            footprint_name: "SMD_0603_METRIC_1608".to_owned(),
            value: "DRV5032FADBZR".to_owned(),
            mpn: Some("DRV5032FADBZR".to_owned()),
            manufacturer: Some("TI".to_owned()),
            dnp: false,
            in_bom: true,
            on_board: true,
            sch_position: PointMm::new(10.0, 10.0),
            sch_angle_deg: 0.0,
            pcb_position: PointMm::new(60.0, 10.0),
            pcb_angle_deg: 0.0,
            pcb_layer: CopperLayer::FrontCu,
            pin_nets: BTreeMap::new(),
            no_connect_pins: BTreeSet::new(),
            properties: BTreeMap::new(),
        },
    );

    let toml_spec = r#"
board = "Negative-Set-A"

[[rules]]
id = "fail_pin_assert"
kind = "pin_assert"
refdes = "U1"
pin = "3"
expected_net = "WRONG_NET_NAME"

[[rules]]
id = "fail_series_chain"
kind = "series_chain"
start_net = "DISPLAY_QSPI_CLOCK"
end_net = "NONEXISTENT_END_NET"
steps = [{ refdes = "R1" }]

[[rules]]
id = "fail_no_connect"
kind = "no_connect"
refdes = "U1"
pins = ["7", "8", "9"]
require_explicit_marker = true

[[rules]]
id = "fail_forbidden"
kind = "forbidden"
mpns = ["DRV5032FADBZR"]
"#;
    let suite = parse_connectivity_suite(toml_spec)?;
    let report = evaluate_connectivity_design(&suite, &design)?;
    assert!(!report.passed);
    assert_eq!(report.failed_rules, 4);
    Ok(())
}

#[test]
fn negative_net_rule_power_rail_two_terminal_and_voltage_divider() -> TestResult {
    let mut design = common::build_compliant_design();
    common::add_passive(
        &mut design,
        "C99",
        "CAPACITOR_0603_10UF",
        "10uF",
        "GRM188R61A106ME69D",
        "USB_HOST_5V_VBUS",
        "GND",
        PointMm::new(55.0, 15.0),
    );
    common::add_passive(
        &mut design,
        "C100",
        "CAPACITOR_0603_100NF",
        "100nF",
        "GRM188R71E104KA01D",
        "POWER_MUX_PRIORITY_TAP",
        "GND",
        PointMm::new(56.0, 16.0),
    );
    if let Some(u1) = design.components.get_mut("U1") {
        u1.pin_nets
            .insert("99".to_owned(), "DANGLING_SINGLE_PIN_NET".to_owned());
    }

    let toml_spec = r#"
board = "Negative-Set-B"

[[rules]]
id = "fail_dangling_net"
kind = "net_rule"
all_nets = true
forbid_dangling = true

[[rules]]
id = "fail_vbus_over_10uf"
kind = "power_rail"
net = "USB_HOST_5V_VBUS"
ground_net = "GND"
max_capacitance_uf = 10.0

[[rules]]
id = "fail_missing_rail_typo"
kind = "power_rail"
net = "TYPO_NONEXISTENT_VBUS"
ground_net = "GND"
max_capacitance_uf = 10.0

[[rules]]
id = "fail_two_terminal_wrong_value"
kind = "two_terminal"
net_a = "POGO_DOCK_ID_ADC"
net_b = "GND"
expected_ohms = 4700.0

[[rules]]
id = "fail_divider_tap_cap"
kind = "voltage_divider"
top_net = "USB_HOST_5V_VBUS"
tap_net = "POWER_MUX_PRIORITY_TAP"
bottom_net = "GND"
input_voltage_v = 5.0
min_v = 1.05
max_v = 1.25
forbid_cap_on_tap = true
"#;
    let suite = parse_connectivity_suite(toml_spec)?;
    let report = evaluate_connectivity_design(&suite, &design)?;
    assert!(!report.passed);
    assert_eq!(report.failed_rules, 5);
    Ok(())
}

#[test]
fn negative_diff_pair_firmware_lock_and_bom_consolidation() -> TestResult {
    let mut design = common::build_compliant_design();
    if let Some(u1) = design.components.get_mut("U1") {
        // Attach an extra MCU pin onto MCU_USB_D_POSITIVE to test pin-level stub detection.
        u1.pin_nets
            .insert("12".to_owned(), "MCU_USB_D_POSITIVE".to_owned());
    }
    if let Some(r8) = design.components.get_mut("R8") {
        r8.library = "GPLIB_GENERIC".to_owned();
    }

    let toml_spec = r##"
board = "Negative-Set-C"

[[rules]]
id = "fail_diff_pair_stub"
kind = "diff_pair"
source_pos = { refdes = "J1", pin = "3" }
source_neg = { refdes = "J1", pin = "4" }
target_pos = { refdes = "U1", pin = "10" }
target_neg = { refdes = "U1", pin = "11" }
allowed_series_refdes = ["U2"]
forbid_single_ended_stubs = true

[[rules]]
id = "fail_firmware_mismatch"
kind = "firmware_pin_lock"
format = "c_header"
source_text = "#define OWO_PIN_DISPLAY_QSPI_CLK 10\n"
mcu_refdes = "U1"
pin_prefix = "GPIO"
[rules.expected_macro_nets]
OWO_PIN_DISPLAY_QSPI_CLK = "DISPLAY_QSPI_CLOCK"

[[rules]]
id = "fail_bom_purity_and_sku"
kind = "bom_consolidation"
max_resistor_skus = 2
required_library = "OwO-Custom-Parts"
"##;
    let suite = parse_connectivity_suite(toml_spec)?;
    let report = evaluate_connectivity_design(&suite, &design)?;
    assert!(!report.passed);
    assert_eq!(report.failed_rules, 3);
    Ok(())
}

#[test]
fn voltage_divider_parallel_and_tolerance_and_c_preprocessor_pin_locks() -> TestResult {
    let mut design = common::build_compliant_design();

    // Nominal 10k/10k on 3.3V = 1.65V (inside 1.60..1.70V), but with 5% resistors worst-case is [1.493V, 1.815V].
    let tight_divider_toml = r#"
board = "Tolerance-Boundary"

[[rules]]
id = "divider_worst_case_breach"
kind = "voltage_divider"
top_net = "SYSTEM_3V3"
tap_net = "POGO_DOCK_ID_ADC"
bottom_net = "GND"
input_voltage_v = 3.3
resistor_tolerance_pct = 5.0
min_v = 1.60
max_v = 1.70
"#;
    let suite = parse_connectivity_suite(tight_divider_toml)?;
    let report = evaluate_connectivity_design(&suite, &design)?;
    assert!(!report.passed);

    // Adding a second 10k resistor in parallel on the bottom leg drops R_bot to 5k (1.10V < 1.35V).
    common::add_passive(
        &mut design,
        "R5B",
        "RESISTOR_0603_10K",
        "10k",
        "RC0603FR-0710KL",
        "POGO_DOCK_ID_ADC",
        "GND",
        PointMm::new(41.0, 24.0),
    );
    let parallel_toml = r#"
board = "Parallel-Leg-Detection"

[[rules]]
id = "divider_parallel_breach"
kind = "voltage_divider"
top_net = "SYSTEM_3V3"
tap_net = "POGO_DOCK_ID_ADC"
bottom_net = "GND"
input_voltage_v = 3.3
resistor_tolerance_pct = 1.0
min_v = 1.35
max_v = 1.95
"#;
    let p_report =
        evaluate_connectivity_design(&parse_connectivity_suite(parallel_toml)?, &design)?;
    assert!(!p_report.passed);

    // Conditional C header (#if defined(...) / #else / #endif + multi-line comments + parens + hex).
    let preproc_toml = r##"
board = "C-Preprocessor-PinLock"

[[rules]]
id = "c_header_conditionals"
kind = "firmware_pin_lock"
format = "c_header"
defines = ["CONFIG_OWO_BOARD_TERMINAL_V3"]
mcu_refdes = "U1"
pin_prefix = "GPIO"
source_text = """
/* multi-line comment
#define OWO_PIN_DISPLAY_QSPI_CLK 99
*/
#if defined(CONFIG_OWO_BOARD_WAVESHARE_241)
#define OWO_PIN_DISPLAY_QSPI_CLK 99
#else
#define OWO_PIN_DISPLAY_QSPI_CLK ( 12 )
#define OWO_PIN_DISPLAY_QSPI_CS  0x0Au
#endif
"""
[rules.expected_macro_nets]
OWO_PIN_DISPLAY_QSPI_CLK = "DISPLAY_QSPI_CLOCK"
OWO_PIN_DISPLAY_QSPI_CS = "DISPLAY_QSPI_CHIP_SELECT_N"
"##;
    let c_report = evaluate_connectivity_design(&parse_connectivity_suite(preproc_toml)?, &design)?;
    assert!(
        c_report.passed,
        "unexpected failures: {:?}",
        c_report.results
    );

    let traversal_toml = r#"
board = "Traversal-Reject"

[[rules]]
id = "bad_path"
kind = "firmware_pin_lock"
format = "c_header"
source_path = "../../etc/passwd"
mcu_refdes = "U1"
[rules.expected_macro_nets]
FOO = "BAR"
"#;
    let bad_suite = parse_connectivity_suite(traversal_toml)?;
    let err = evaluate_connectivity_design(&bad_suite, &design).err();
    assert!(matches!(
        err,
        Some(CadCoreError::InvalidConnectivityRule { .. })
    ));
    Ok(())
}

#[test]
fn firmware_pin_lock_resolves_verbose_symbol_pin_prefixes_and_qmk_gp_aliases() -> TestResult {
    let mut design = common::build_compliant_design();
    if let Some(u1_sym) = design.symbols.get_mut("OwO-Custom-Parts:ESP32_S3_MCU") {
        if let Some(pin12) = u1_sym.pins.get_mut("12") {
            pin12.name = "GPIO12_DISPLAY_QSPI_CLOCK".to_owned();
        }
        if let Some(pin10) = u1_sym.pins.get_mut("10") {
            pin10.name = "GPIO10_DISPLAY_QSPI_CHIP_SELECT_N".to_owned();
        }
    }

    let toml_spec = r##"
board = "Verbose-And-QMK-Pin-Aliases"

[[rules]]
id = "verbose_c_header_prefix"
kind = "firmware_pin_lock"
format = "c_header"
source_text = "#define OWO_PIN_DISP_CLK 12\n"
mcu_refdes = "U1"
pin_prefix = "GPIO"
[rules.expected_macro_nets]
OWO_PIN_DISP_CLK = "DISPLAY_QSPI_CLOCK"

[[rules]]
id = "qmk_gp_to_verbose_gpio"
kind = "firmware_pin_lock"
format = "qmk_keyboard_json"
source_text = "{\"matrix_pins\":{\"direct\":[[\"GP12\",\"GP10\"]]}}"
mcu_refdes = "U1"
pin_prefix = ""
[rules.expected_macro_nets]
"matrix_pins.direct[0][0]" = "DISPLAY_QSPI_CLOCK"
"matrix_pins.direct[0][1]" = "DISPLAY_QSPI_CHIP_SELECT_N"
"##;
    let suite = parse_connectivity_suite(toml_spec)?;
    let report = evaluate_connectivity_design(&suite, &design)?;
    assert!(
        report.passed,
        "expected verbose GPIO and QMK GP aliases to pass: {:?}",
        report.results
    );

    // Ambiguous prefix ("DISP") matching two pins (`DISP_CLOCK` and `DISP_CS`)
    // must NOT silently pick the first BTreeMap entry.
    if let Some(u1_sym) = design.symbols.get_mut("OwO-Custom-Parts:ESP32_S3_MCU") {
        if let Some(pin12) = u1_sym.pins.get_mut("12") {
            pin12.name = "DISP_CLOCK".to_owned();
        }
        if let Some(pin10) = u1_sym.pins.get_mut("10") {
            pin10.name = "DISP_CS".to_owned();
        }
    }
    let ambig_toml = r#"
board = "Ambiguous-Pin-Prefix-Rejected"

[[rules]]
id = "ambiguous_disp_prefix"
kind = "pin_assert"
refdes = "U1"
pin = "DISP"
expected_net = "DISPLAY_QSPI_CLOCK"
"#;
    let ambig_suite = parse_connectivity_suite(ambig_toml)?;
    let ambig_report = evaluate_connectivity_design(&ambig_suite, &design)?;
    assert!(
        !ambig_report.passed,
        "ambiguous pin prefix must not silently match the first BTreeMap entry"
    );
    Ok(())
}

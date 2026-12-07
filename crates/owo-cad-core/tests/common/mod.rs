//! Shared synthetic `DesignIr` fixture builders for `owo-cad-core` integration tests.

use std::collections::{BTreeMap, BTreeSet};

use owo_cad_core::ir::{
    BoardFinish, ComponentInstance, CopperLayer, CopperZone, DesignIr, DrcConfig, FootprintDef,
    KeepoutZone, NetDef, OWO_CUSTOM_LIBRARY_NAME, PadDef, PadKind, PadShape, PinDirection,
    SymbolDef, SymbolPinDef, TrackArc, TrackSegment, ViaDef,
};
use owo_cad_core::units::{PointMm, RectMm};

/// Builds a two-terminal symbol definition in `OwO-Custom-Parts`.
pub fn make_two_pin_symbol(
    name: &str,
    ref_prefix: &str,
    default_value: &str,
    footprint: &str,
    mpn: &str,
) -> SymbolDef {
    let mut pins = BTreeMap::new();
    pins.insert(
        "1".to_owned(),
        SymbolPinDef {
            number: "1".to_owned(),
            name: "TERMINAL_1".to_owned(),
            direction: PinDirection::Passive,
            at: PointMm::new(-2.54, 0.0),
            angle_deg: 0.0,
            length_mm: 2.54,
        },
    );
    pins.insert(
        "2".to_owned(),
        SymbolPinDef {
            number: "2".to_owned(),
            name: "TERMINAL_2".to_owned(),
            direction: PinDirection::Passive,
            at: PointMm::new(2.54, 0.0),
            angle_deg: 180.0,
            length_mm: 2.54,
        },
    );
    SymbolDef {
        library: OWO_CUSTOM_LIBRARY_NAME.to_owned(),
        name: name.to_owned(),
        reference_prefix: ref_prefix.to_owned(),
        default_value: default_value.to_owned(),
        footprint: format!("{OWO_CUSTOM_LIBRARY_NAME}:{footprint}"),
        datasheet: "hardware/datasheets/synthetic.pdf".to_owned(),
        description: format!("Synthetic {name}"),
        mpn: Some(mpn.to_owned()),
        manufacturer: Some("Yageo".to_owned()),
        is_power: false,
        in_bom: true,
        on_board: true,
        in_pos_files: true,
        pins,
    }
}

/// Builds a two-pad 0603 SMD footprint in `OwO-Custom-Parts`.
pub fn make_two_pad_footprint(name: &str) -> FootprintDef {
    let mut pads = BTreeMap::new();
    pads.insert(
        "1".to_owned(),
        PadDef {
            number: "1".to_owned(),
            kind: PadKind::Smd,
            shape: PadShape::RoundRect,
            at: PointMm::new(-0.8, 0.0),
            angle_deg: 0.0,
            size_x_mm: 0.9,
            size_y_mm: 0.95,
            drill_mm: None,
            layers: vec!["F.Cu".to_owned(), "F.Mask".to_owned(), "F.Paste".to_owned()],
        },
    );
    pads.insert(
        "2".to_owned(),
        PadDef {
            number: "2".to_owned(),
            kind: PadKind::Smd,
            shape: PadShape::RoundRect,
            at: PointMm::new(0.8, 0.0),
            angle_deg: 0.0,
            size_x_mm: 0.9,
            size_y_mm: 0.95,
            drill_mm: None,
            layers: vec!["F.Cu".to_owned(), "F.Mask".to_owned(), "F.Paste".to_owned()],
        },
    );
    FootprintDef {
        library: OWO_CUSTOM_LIBRARY_NAME.to_owned(),
        name: name.to_owned(),
        description: "Synthetic IPC-7351B 0603 land pattern".to_owned(),
        courtyard: Some(RectMm::new(-1.5, -0.75, 1.5, 0.75)),
        model_3d_path: Some(format!(
            "${{KIPRJMOD}}/../libraries/OwO-Custom-Parts.3dshapes/{name}.step"
        )),
        pads,
    }
}

/// Inserts a two-terminal 0603 passive component into `design` (`RULE-027` shared test helper).
#[allow(clippy::too_many_arguments)]
pub fn add_passive(
    design: &mut DesignIr,
    refdes: &str,
    symbol: &str,
    value: &str,
    mpn: &str,
    net1: &str,
    net2: &str,
    pcb_pos: PointMm,
) {
    let mut pins = BTreeMap::new();
    pins.insert("1".to_owned(), net1.to_owned());
    pins.insert("2".to_owned(), net2.to_owned());
    design.components.insert(
        refdes.to_owned(),
        ComponentInstance {
            refdes: refdes.to_owned(),
            library: OWO_CUSTOM_LIBRARY_NAME.to_owned(),
            symbol_name: symbol.to_owned(),
            footprint_library: OWO_CUSTOM_LIBRARY_NAME.to_owned(),
            footprint_name: "SMD_0603_METRIC_1608".to_owned(),
            value: value.to_owned(),
            mpn: Some(mpn.to_owned()),
            manufacturer: Some("Yageo".to_owned()),
            dnp: false,
            in_bom: true,
            on_board: true,
            sch_position: PointMm::new(pcb_pos.x, pcb_pos.y),
            sch_angle_deg: 0.0,
            pcb_position: pcb_pos,
            pcb_angle_deg: 0.0,
            pcb_layer: CopperLayer::FrontCu,
            pin_nets: pins,
            no_connect_pins: BTreeSet::new(),
            properties: BTreeMap::new(),
        },
    );
}

/// Builds a clean, rule-compliant synthetic OwO Terminal-inspired `DesignIr` that passes all 7 lint rules and all 11 connectivity rule families.
pub fn build_compliant_design() -> DesignIr {
    let mut design = DesignIr::new("OwO-Synthetic-Board");
    design.revision = "V3-TEST".to_owned();
    design.board_finish = BoardFinish::owo_black_and_gold();
    design.drc_rules = DrcConfig::default();
    design.board_outline = RectMm::new(0.0, 0.0, 70.0, 48.0).to_polygon();

    let mut mcu_pins = BTreeMap::new();
    for (num, name, dir, y) in [
        ("1", "VDD_3V3", PinDirection::PowerIn, 0.0),
        ("2", "GND", PinDirection::PowerIn, 2.54),
        ("3", "GPIO12", PinDirection::Bidirectional, 5.08),
        ("4", "GPIO10", PinDirection::Bidirectional, 7.62),
        ("5", "GPIO42", PinDirection::Bidirectional, 10.16),
        ("6", "GPIO4", PinDirection::Input, 12.70),
        ("7", "GPIO35", PinDirection::NoConnect, 15.24),
        ("8", "GPIO36", PinDirection::NoConnect, 17.78),
        ("9", "GPIO37", PinDirection::NoConnect, 20.32),
        ("10", "USB_D_POSITIVE", PinDirection::Bidirectional, 22.86),
        ("11", "USB_D_NEGATIVE", PinDirection::Bidirectional, 25.40),
        ("12", "GP2", PinDirection::Input, 27.94),
        ("13", "GP3", PinDirection::Input, 30.48),
        ("14", "GP4", PinDirection::Input, 33.02),
        ("15", "GP16", PinDirection::Output, 35.56),
    ] {
        mcu_pins.insert(
            num.to_owned(),
            SymbolPinDef {
                number: num.to_owned(),
                name: name.to_owned(),
                direction: dir,
                at: PointMm::new(0.0, y),
                angle_deg: 0.0,
                length_mm: 2.54,
            },
        );
    }

    let mcu_sym = SymbolDef {
        library: OWO_CUSTOM_LIBRARY_NAME.to_owned(),
        name: "ESP32_S3_SYNTHETIC_MCU".to_owned(),
        reference_prefix: "U".to_owned(),
        default_value: "ESP32-S3-WROOM-1-N16R8".to_owned(),
        footprint: format!("{OWO_CUSTOM_LIBRARY_NAME}:MCU_QFN_SYNTHETIC"),
        datasheet: "hardware/datasheets/esp32-s3.pdf".to_owned(),
        description: "Synthetic MCU".to_owned(),
        mpn: Some("ESP32-S3-WROOM-1-N16R8".to_owned()),
        manufacturer: Some("Espressif Systems".to_owned()),
        is_power: false,
        in_bom: true,
        on_board: true,
        in_pos_files: true,
        pins: mcu_pins,
    };

    let mut usb_pins = BTreeMap::new();
    for (num, name, dir, y) in [
        ("1", "VBUS", PinDirection::PowerOut, 0.0),
        ("2", "GND", PinDirection::PowerIn, 2.54),
        ("3", "USB_D_POSITIVE", PinDirection::Bidirectional, 5.08),
        ("4", "USB_D_NEGATIVE", PinDirection::Bidirectional, 7.62),
    ] {
        usb_pins.insert(
            num.to_owned(),
            SymbolPinDef {
                number: num.to_owned(),
                name: name.to_owned(),
                direction: dir,
                at: PointMm::new(0.0, y),
                angle_deg: 0.0,
                length_mm: 2.54,
            },
        );
    }
    let usb_sym = SymbolDef {
        library: OWO_CUSTOM_LIBRARY_NAME.to_owned(),
        name: "GCT_USB4105_SYNTHETIC".to_owned(),
        reference_prefix: "J".to_owned(),
        default_value: "USB4105-GF-A".to_owned(),
        footprint: format!("{OWO_CUSTOM_LIBRARY_NAME}:USB_CONN_SYNTHETIC"),
        datasheet: "hardware/datasheets/usb4105.pdf".to_owned(),
        description: "Synthetic USB-C connector".to_owned(),
        mpn: Some("USB4105-GF-A".to_owned()),
        manufacturer: Some("GCT".to_owned()),
        is_power: false,
        in_bom: true,
        on_board: true,
        in_pos_files: true,
        pins: usb_pins,
    };

    let mut esd_pins = BTreeMap::new();
    for (num, name, dir, y) in [
        ("1", "IO1_IN", PinDirection::Bidirectional, 0.0),
        ("2", "GND", PinDirection::PowerIn, 2.54),
        ("3", "IO2_IN", PinDirection::Bidirectional, 5.08),
        ("4", "IO2_OUT", PinDirection::Bidirectional, 7.62),
        ("5", "VBUS_CLAMP", PinDirection::PowerIn, 10.16),
        ("6", "IO1_OUT", PinDirection::Bidirectional, 12.70),
    ] {
        esd_pins.insert(
            num.to_owned(),
            SymbolPinDef {
                number: num.to_owned(),
                name: name.to_owned(),
                direction: dir,
                at: PointMm::new(0.0, y),
                angle_deg: 0.0,
                length_mm: 2.54,
            },
        );
    }
    let esd_sym = SymbolDef {
        library: OWO_CUSTOM_LIBRARY_NAME.to_owned(),
        name: "USBLC6_2SC6_ESD".to_owned(),
        reference_prefix: "U".to_owned(),
        default_value: "USBLC6-2SC6".to_owned(),
        footprint: format!("{OWO_CUSTOM_LIBRARY_NAME}:SOT23_6_SYNTHETIC"),
        datasheet: "hardware/datasheets/usblc6.pdf".to_owned(),
        description: "Synthetic USB ESD array".to_owned(),
        mpn: Some("USBLC6-2SC6".to_owned()),
        manufacturer: Some("STMicroelectronics".to_owned()),
        is_power: false,
        in_bom: true,
        on_board: true,
        in_pos_files: true,
        pins: esd_pins,
    };

    let r10k = make_two_pin_symbol(
        "RESISTOR_0603_10K",
        "R",
        "10k",
        "SMD_0603_METRIC_1608",
        "RC0603FR-0710KL",
    );
    let r33r = make_two_pin_symbol(
        "RESISTOR_0603_33R",
        "R",
        "33R",
        "SMD_0603_METRIC_1608",
        "RC0603FR-0733RL",
    );
    let r330k = make_two_pin_symbol(
        "RESISTOR_0603_330K",
        "R",
        "330k",
        "SMD_0603_METRIC_1608",
        "RC0603FR-07330KL",
    );
    let r100k = make_two_pin_symbol(
        "RESISTOR_0603_100K",
        "R",
        "100k",
        "SMD_0603_METRIC_1608",
        "RC0603FR-07100KL",
    );
    let c4u7 = make_two_pin_symbol(
        "CAPACITOR_0603_4UF7",
        "C",
        "4.7uF",
        "SMD_0603_METRIC_1608",
        "GRM188R61A475KA73D",
    );
    let c100n = make_two_pin_symbol(
        "CAPACITOR_0603_100NF",
        "C",
        "100nF",
        "SMD_0603_METRIC_1608",
        "GRM188R71E104KA01D",
    );
    let c10u = make_two_pin_symbol(
        "CAPACITOR_0603_10UF",
        "C",
        "10uF",
        "SMD_0603_METRIC_1608",
        "GRM188R61A106ME69D",
    );
    let l3u3 = make_two_pin_symbol(
        "TDK_SPM4020T_3R3M_POWER_INDUCTOR",
        "L",
        "3.3uH",
        "SMD_0603_METRIC_1608",
        "SPM4020T-3R3M-LR",
    );

    for sym in [
        mcu_sym, usb_sym, esd_sym, r10k, r33r, r330k, r100k, c4u7, c100n, c10u, l3u3,
    ] {
        design
            .symbols
            .insert(format!("{}:{}", sym.library, sym.name), sym);
    }

    let fp_0603 = make_two_pad_footprint("SMD_0603_METRIC_1608");
    let mut fp_mcu_pads = BTreeMap::new();
    for idx in 1..=15 {
        fp_mcu_pads.insert(
            idx.to_string(),
            PadDef {
                number: idx.to_string(),
                kind: PadKind::Smd,
                shape: PadShape::RoundRect,
                at: PointMm::new(0.0, f64::from(idx) * 0.5),
                angle_deg: 0.0,
                size_x_mm: 0.6,
                size_y_mm: 0.3,
                drill_mm: None,
                layers: vec!["F.Cu".to_owned(), "F.Mask".to_owned(), "F.Paste".to_owned()],
            },
        );
    }
    let fp_mcu = FootprintDef {
        library: OWO_CUSTOM_LIBRARY_NAME.to_owned(),
        name: "MCU_QFN_SYNTHETIC".to_owned(),
        description: "Synthetic MCU footprint".to_owned(),
        courtyard: Some(RectMm::new(-3.0, -3.0, 3.0, 9.0)),
        model_3d_path: Some(
            "${KIPRJMOD}/../libraries/OwO-Custom-Parts.3dshapes/MCU_QFN_SYNTHETIC.step".to_owned(),
        ),
        pads: fp_mcu_pads,
    };

    let mut fp_usb_pads = BTreeMap::new();
    for idx in 1..=4 {
        fp_usb_pads.insert(
            idx.to_string(),
            PadDef {
                number: idx.to_string(),
                kind: PadKind::Smd,
                shape: PadShape::RoundRect,
                at: PointMm::new(0.0, f64::from(idx) * 0.8),
                angle_deg: 0.0,
                size_x_mm: 0.6,
                size_y_mm: 0.4,
                drill_mm: None,
                layers: vec!["F.Cu".to_owned(), "F.Mask".to_owned(), "F.Paste".to_owned()],
            },
        );
    }
    let fp_usb = FootprintDef {
        library: OWO_CUSTOM_LIBRARY_NAME.to_owned(),
        name: "USB_CONN_SYNTHETIC".to_owned(),
        description: "Synthetic USB-C footprint".to_owned(),
        courtyard: Some(RectMm::new(-2.0, -2.0, 2.0, 4.0)),
        model_3d_path: None,
        pads: fp_usb_pads,
    };

    let mut fp_esd_pads = BTreeMap::new();
    for idx in 1..=6 {
        fp_esd_pads.insert(
            idx.to_string(),
            PadDef {
                number: idx.to_string(),
                kind: PadKind::Smd,
                shape: PadShape::RoundRect,
                at: PointMm::new(0.0, f64::from(idx) * 0.6),
                angle_deg: 0.0,
                size_x_mm: 0.5,
                size_y_mm: 0.35,
                drill_mm: None,
                layers: vec!["F.Cu".to_owned(), "F.Mask".to_owned(), "F.Paste".to_owned()],
            },
        );
    }
    let fp_esd = FootprintDef {
        library: OWO_CUSTOM_LIBRARY_NAME.to_owned(),
        name: "SOT23_6_SYNTHETIC".to_owned(),
        description: "Synthetic SOT23-6 footprint".to_owned(),
        courtyard: Some(RectMm::new(-1.5, -1.5, 1.5, 4.5)),
        model_3d_path: None,
        pads: fp_esd_pads,
    };

    for fp in [fp_0603, fp_mcu, fp_usb, fp_esd] {
        design
            .footprints
            .insert(format!("{}:{}", fp.library, fp.name), fp);
    }

    for (name, is_power, net_class) in [
        ("GND", true, None),
        ("USB_HOST_5V_VBUS", true, None),
        ("SYSTEM_3V3", true, None),
        ("USB_HOST_D_POSITIVE", false, Some("USB2_90OHM_DIFF")),
        ("USB_HOST_D_NEGATIVE", false, Some("USB2_90OHM_DIFF")),
        ("MCU_USB_D_POSITIVE", false, Some("USB2_90OHM_DIFF")),
        ("MCU_USB_D_NEGATIVE", false, Some("USB2_90OHM_DIFF")),
        ("DISPLAY_QSPI_CLOCK", false, None),
        ("DISPLAY_QSPI_CLOCK_DAMPED", false, None),
        ("DISPLAY_QSPI_CHIP_SELECT_N", false, None),
        ("AUDIO_AMPLIFIER_ENABLE", false, None),
        ("POGO_DOCK_ID_ADC", false, None),
        ("POWER_MUX_PRIORITY_TAP", false, None),
        ("KEY_SWITCH_LEFT_INPUT", false, None),
        ("KEY_SWITCH_MIDDLE_INPUT", false, None),
        ("KEY_SWITCH_RIGHT_INPUT", false, None),
        ("AMBIENT_RGB_DATA_LINE", false, None),
    ] {
        design.nets.insert(
            name.to_owned(),
            NetDef {
                name: name.to_owned(),
                net_class: net_class.map(str::to_owned),
                is_power,
            },
        );
    }

    let mut u1_pins = BTreeMap::new();
    u1_pins.insert("1".to_owned(), "SYSTEM_3V3".to_owned());
    u1_pins.insert("2".to_owned(), "GND".to_owned());
    u1_pins.insert("3".to_owned(), "DISPLAY_QSPI_CLOCK".to_owned());
    u1_pins.insert("4".to_owned(), "DISPLAY_QSPI_CHIP_SELECT_N".to_owned());
    u1_pins.insert("5".to_owned(), "AUDIO_AMPLIFIER_ENABLE".to_owned());
    u1_pins.insert("6".to_owned(), "POGO_DOCK_ID_ADC".to_owned());
    u1_pins.insert("10".to_owned(), "MCU_USB_D_POSITIVE".to_owned());
    u1_pins.insert("11".to_owned(), "MCU_USB_D_NEGATIVE".to_owned());
    u1_pins.insert("12".to_owned(), "KEY_SWITCH_LEFT_INPUT".to_owned());
    u1_pins.insert("13".to_owned(), "KEY_SWITCH_MIDDLE_INPUT".to_owned());
    u1_pins.insert("14".to_owned(), "KEY_SWITCH_RIGHT_INPUT".to_owned());
    u1_pins.insert("15".to_owned(), "AMBIENT_RGB_DATA_LINE".to_owned());

    let u1_nc: BTreeSet<String> = ["7", "8", "9"].into_iter().map(str::to_owned).collect();

    design.components.insert(
        "U1".to_owned(),
        ComponentInstance {
            refdes: "U1".to_owned(),
            library: OWO_CUSTOM_LIBRARY_NAME.to_owned(),
            symbol_name: "ESP32_S3_SYNTHETIC_MCU".to_owned(),
            footprint_library: OWO_CUSTOM_LIBRARY_NAME.to_owned(),
            footprint_name: "MCU_QFN_SYNTHETIC".to_owned(),
            value: "ESP32-S3-WROOM-1-N16R8".to_owned(),
            mpn: Some("ESP32-S3-WROOM-1-N16R8".to_owned()),
            manufacturer: Some("Espressif Systems".to_owned()),
            dnp: false,
            in_bom: true,
            on_board: true,
            sch_position: PointMm::new(50.8, 50.8),
            sch_angle_deg: 0.0,
            pcb_position: PointMm::new(25.0, 20.0),
            pcb_angle_deg: 0.0,
            pcb_layer: CopperLayer::FrontCu,
            pin_nets: u1_pins,
            no_connect_pins: u1_nc,
            properties: BTreeMap::new(),
        },
    );

    let mut j1_pins = BTreeMap::new();
    j1_pins.insert("1".to_owned(), "USB_HOST_5V_VBUS".to_owned());
    j1_pins.insert("2".to_owned(), "GND".to_owned());
    j1_pins.insert("3".to_owned(), "USB_HOST_D_POSITIVE".to_owned());
    j1_pins.insert("4".to_owned(), "USB_HOST_D_NEGATIVE".to_owned());
    design.components.insert(
        "J1".to_owned(),
        ComponentInstance {
            refdes: "J1".to_owned(),
            library: OWO_CUSTOM_LIBRARY_NAME.to_owned(),
            symbol_name: "GCT_USB4105_SYNTHETIC".to_owned(),
            footprint_library: OWO_CUSTOM_LIBRARY_NAME.to_owned(),
            footprint_name: "USB_CONN_SYNTHETIC".to_owned(),
            value: "USB4105-GF-A".to_owned(),
            mpn: Some("USB4105-GF-A".to_owned()),
            manufacturer: Some("GCT".to_owned()),
            dnp: false,
            in_bom: true,
            on_board: true,
            sch_position: PointMm::new(20.32, 50.8),
            sch_angle_deg: 0.0,
            pcb_position: PointMm::new(55.0, 42.0),
            pcb_angle_deg: 0.0,
            pcb_layer: CopperLayer::FrontCu,
            pin_nets: j1_pins,
            no_connect_pins: BTreeSet::new(),
            properties: BTreeMap::new(),
        },
    );

    let mut u2_pins = BTreeMap::new();
    u2_pins.insert("1".to_owned(), "USB_HOST_D_POSITIVE".to_owned());
    u2_pins.insert("6".to_owned(), "MCU_USB_D_POSITIVE".to_owned());
    u2_pins.insert("3".to_owned(), "USB_HOST_D_NEGATIVE".to_owned());
    u2_pins.insert("4".to_owned(), "MCU_USB_D_NEGATIVE".to_owned());
    u2_pins.insert("2".to_owned(), "GND".to_owned());
    u2_pins.insert("5".to_owned(), "USB_HOST_5V_VBUS".to_owned());
    design.components.insert(
        "U2".to_owned(),
        ComponentInstance {
            refdes: "U2".to_owned(),
            library: OWO_CUSTOM_LIBRARY_NAME.to_owned(),
            symbol_name: "USBLC6_2SC6_ESD".to_owned(),
            footprint_library: OWO_CUSTOM_LIBRARY_NAME.to_owned(),
            footprint_name: "SOT23_6_SYNTHETIC".to_owned(),
            value: "USBLC6-2SC6".to_owned(),
            mpn: Some("USBLC6-2SC6".to_owned()),
            manufacturer: Some("STMicroelectronics".to_owned()),
            dnp: false,
            in_bom: true,
            on_board: true,
            sch_position: PointMm::new(35.56, 50.8),
            sch_angle_deg: 0.0,
            pcb_position: PointMm::new(45.0, 35.0),
            pcb_angle_deg: 0.0,
            pcb_layer: CopperLayer::FrontCu,
            pin_nets: u2_pins,
            no_connect_pins: BTreeSet::new(),
            properties: BTreeMap::new(),
        },
    );

    add_passive(
        &mut design,
        "C1",
        "CAPACITOR_0603_4UF7",
        "4.7uF",
        "GRM188R61A475KA73D",
        "USB_HOST_5V_VBUS",
        "GND",
        PointMm::new(50.0, 38.0),
    );
    add_passive(
        &mut design,
        "C2",
        "CAPACITOR_0603_100NF",
        "100nF",
        "GRM188R71E104KA01D",
        "USB_HOST_5V_VBUS",
        "GND",
        PointMm::new(50.0, 34.0),
    );
    add_passive(
        &mut design,
        "C3",
        "CAPACITOR_0603_10UF",
        "10uF",
        "GRM188R61A106ME69D",
        "SYSTEM_3V3",
        "GND",
        PointMm::new(30.0, 20.0),
    );
    add_passive(
        &mut design,
        "C4",
        "CAPACITOR_0603_100NF",
        "100nF",
        "GRM188R71E104KA01D",
        "SYSTEM_3V3",
        "GND",
        PointMm::new(30.0, 24.0),
    );
    add_passive(
        &mut design,
        "R1",
        "RESISTOR_0603_33R",
        "33R",
        "RC0603FR-0733RL",
        "DISPLAY_QSPI_CLOCK",
        "DISPLAY_QSPI_CLOCK_DAMPED",
        PointMm::new(35.0, 20.0),
    );
    add_passive(
        &mut design,
        "R2",
        "RESISTOR_0603_10K",
        "10k",
        "RC0603FR-0710KL",
        "DISPLAY_QSPI_CHIP_SELECT_N",
        "SYSTEM_3V3",
        PointMm::new(35.0, 24.0),
    );
    add_passive(
        &mut design,
        "R3",
        "RESISTOR_0603_10K",
        "10k",
        "RC0603FR-0710KL",
        "AUDIO_AMPLIFIER_ENABLE",
        "GND",
        PointMm::new(35.0, 28.0),
    );
    add_passive(
        &mut design,
        "R4",
        "RESISTOR_0603_10K",
        "10k",
        "RC0603FR-0710KL",
        "SYSTEM_3V3",
        "POGO_DOCK_ID_ADC",
        PointMm::new(40.0, 20.0),
    );
    add_passive(
        &mut design,
        "R5",
        "RESISTOR_0603_10K",
        "10k",
        "RC0603FR-0710KL",
        "POGO_DOCK_ID_ADC",
        "GND",
        PointMm::new(40.0, 24.0),
    );
    add_passive(
        &mut design,
        "R6",
        "RESISTOR_0603_330K",
        "330k",
        "RC0603FR-07330KL",
        "USB_HOST_5V_VBUS",
        "POWER_MUX_PRIORITY_TAP",
        PointMm::new(45.0, 20.0),
    );
    add_passive(
        &mut design,
        "R7",
        "RESISTOR_0603_100K",
        "100k",
        "RC0603FR-07100KL",
        "POWER_MUX_PRIORITY_TAP",
        "GND",
        PointMm::new(45.0, 24.0),
    );
    add_passive(
        &mut design,
        "R8",
        "RESISTOR_0603_10K",
        "10k",
        "RC0603FR-0710KL",
        "DISPLAY_QSPI_CLOCK_DAMPED",
        "GND",
        PointMm::new(40.0, 28.0),
    );
    add_passive(
        &mut design,
        "R9",
        "RESISTOR_0603_10K",
        "10k",
        "RC0603FR-0710KL",
        "KEY_SWITCH_LEFT_INPUT",
        "SYSTEM_3V3",
        PointMm::new(40.0, 32.0),
    );
    add_passive(
        &mut design,
        "R10",
        "RESISTOR_0603_10K",
        "10k",
        "RC0603FR-0710KL",
        "KEY_SWITCH_MIDDLE_INPUT",
        "SYSTEM_3V3",
        PointMm::new(40.0, 36.0),
    );
    add_passive(
        &mut design,
        "R11",
        "RESISTOR_0603_10K",
        "10k",
        "RC0603FR-0710KL",
        "KEY_SWITCH_RIGHT_INPUT",
        "SYSTEM_3V3",
        PointMm::new(40.0, 40.0),
    );
    add_passive(
        &mut design,
        "R12",
        "RESISTOR_0603_33R",
        "33R",
        "RC0603FR-0733RL",
        "AMBIENT_RGB_DATA_LINE",
        "GND",
        PointMm::new(45.0, 28.0),
    );
    add_passive(
        &mut design,
        "L1",
        "TDK_SPM4020T_3R3M_POWER_INDUCTOR",
        "3.3uH",
        "SPM4020T-3R3M-LR",
        "USB_HOST_5V_VBUS",
        "SYSTEM_3V3",
        PointMm::new(50.0, 24.0),
    );

    design.tracks.push(TrackSegment {
        start: PointMm::new(25.0, 15.0),
        end: PointMm::new(30.0, 15.0),
        width_mm: 0.24,
        layer: CopperLayer::FrontCu,
        net: "MCU_USB_D_POSITIVE".to_owned(),
    });
    design.tracks.push(TrackSegment {
        start: PointMm::new(30.0, 15.0),
        end: PointMm::new(33.0, 18.0),
        width_mm: 0.24,
        layer: CopperLayer::FrontCu,
        net: "MCU_USB_D_POSITIVE".to_owned(),
    });
    design.tracks.push(TrackSegment {
        start: PointMm::new(33.0, 18.0),
        end: PointMm::new(38.0, 18.0),
        width_mm: 0.24,
        layer: CopperLayer::FrontCu,
        net: "MCU_USB_D_POSITIVE".to_owned(),
    });
    design.arcs.push(TrackArc {
        start: PointMm::new(38.0, 18.0),
        mid: PointMm::new(39.0, 18.2),
        end: PointMm::new(40.0, 18.8),
        width_mm: 0.24,
        layer: CopperLayer::FrontCu,
        net: "MCU_USB_D_POSITIVE".to_owned(),
    });
    design.vias.push(ViaDef {
        at: PointMm::new(32.0, 20.0),
        size_mm: 0.55,
        drill_mm: 0.30,
        layers: (CopperLayer::FrontCu, CopperLayer::BackCu),
        net: "GND".to_owned(),
    });

    design.zones.push(CopperZone {
        name: Some("L2_SOLID_GND".to_owned()),
        net: "GND".to_owned(),
        layer: CopperLayer::Inner1Cu,
        priority: 5,
        clearance_mm: 0.20,
        min_thickness_mm: 0.10,
        polygon: RectMm::new(9.8, 0.3, 69.7, 47.7).to_polygon(),
        filled_polygons: vec![RectMm::new(9.8, 0.3, 69.7, 47.7).to_polygon()],
    });

    design.keepouts.push(KeepoutZone {
        name: "ESP32_ANTENNA_KEEPOUT".to_owned(),
        layers: CopperLayer::all_four().into_iter().collect(),
        disallow_tracks: true,
        disallow_vias: true,
        disallow_pads: true,
        disallow_copperpour: true,
        disallow_footprints: false,
        polygon: RectMm::new(0.0, 10.5, 9.5, 33.5).to_polygon(),
    });

    design
}

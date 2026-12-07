//! TDD integration tests covering positive and negative cases for all 7 OwO linter rules.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use owo_cad_core::ir::{
    CopperLayer, CopperZone, FootprintDef, KeepoutZone, LibraryTableEntry, NetDef,
    OWO_CUSTOM_LIBRARY_NAME, PadDef, PadKind, PadShape, TrackSegment, ViaDef,
};
use owo_cad_core::linter::{LintConfig, LintReport, OwORule, lint_design};
use owo_cad_core::units::{PointMm, RectMm};

type TestResult = Result<(), Box<dyn Error>>;

#[test]
fn compliant_design_passes_all_7_owo_linter_rules_and_serializes_to_json() -> TestResult {
    let design = common::build_compliant_design();
    let mut config = LintConfig::owo_defaults();
    config
        .required_decoupled_rails
        .insert("SYSTEM_3V3".to_owned());

    let report = lint_design(&design, &config);
    assert!(
        report.passed,
        "expected compliant design to pass all 7 lint rules, got findings: {:?}",
        report.findings
    );
    assert_eq!(report.error_count, 0);
    let json = serde_json::to_string_pretty(&report)?;
    let decoded: LintReport = serde_json::from_str(&json)?;
    assert_eq!(report, decoded);
    Ok(())
}

#[test]
fn rule_1_rejects_vbus_over_10uf_and_missing_rail_decoupling() -> TestResult {
    let mut design = common::build_compliant_design();
    common::add_passive(
        &mut design,
        "C50",
        "CAPACITOR_0603_10UF",
        "10uF",
        "GRM188R61A106ME69D",
        "USB_HOST_5V_VBUS",
        "GND",
        PointMm::new(52.0, 20.0),
    );
    design.components.remove("C4");

    let mut config = LintConfig::owo_defaults();
    config
        .required_decoupled_rails
        .insert("SYSTEM_3V3".to_owned());

    let report = lint_design(&design, &config);
    assert!(!report.passed);
    let rule1_findings: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule == OwORule::Rule1DecouplingAndVbus)
        .collect();
    assert!(rule1_findings.len() >= 2);
    Ok(())
}

#[test]
fn rule_2_rejects_degenerate_duplicate_and_gratuitous_meander_tracks() -> TestResult {
    let mut design = common::build_compliant_design();
    design.tracks.push(TrackSegment {
        start: PointMm::new(20.0, 10.0),
        end: PointMm::new(20.0, 10.0),
        width_mm: 0.15,
        layer: CopperLayer::FrontCu,
        net: "DISPLAY_QSPI_CLOCK".to_owned(),
    });
    let dup = TrackSegment {
        start: PointMm::new(22.0, 10.0),
        end: PointMm::new(26.0, 10.0),
        width_mm: 0.15,
        layer: CopperLayer::FrontCu,
        net: "DISPLAY_QSPI_CLOCK".to_owned(),
    };
    design.tracks.push(dup.clone());
    design.tracks.push(dup);

    let report = lint_design(&design, &LintConfig::owo_defaults());
    assert!(!report.passed);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule == OwORule::Rule2StraightRouting)
    );
    Ok(())
}

#[test]
fn rule_3_enforces_130_degree_minimum_corner_boundary_t_and_x_junctions() -> TestResult {
    let config = LintConfig::owo_defaults();

    let lint_corner_angle = |angle_deg: f64| -> LintReport {
        let mut design = common::build_compliant_design();
        design.tracks.clear();
        design.arcs.clear();
        // First ray runs from (30, 30) toward (-1, 0); second ray departs at `180 - angle_deg`.
        let rad = (180.0 - angle_deg).to_radians();
        let end = PointMm::new(30.0 + 5.0 * rad.cos(), 30.0 + 5.0 * rad.sin());
        design.tracks.push(TrackSegment {
            start: PointMm::new(25.0, 30.0),
            end: PointMm::new(30.0, 30.0),
            width_mm: 0.15,
            layer: CopperLayer::FrontCu,
            net: "DISPLAY_QSPI_CLOCK".to_owned(),
        });
        design.tracks.push(TrackSegment {
            start: PointMm::new(30.0, 30.0),
            end,
            width_mm: 0.15,
            layer: CopperLayer::FrontCu,
            net: "DISPLAY_QSPI_CLOCK".to_owned(),
        });
        lint_design(&design, &config)
    };

    for failing_angle in [45.0, 89.0, 90.0, 129.0, 129.9] {
        let report = lint_corner_angle(failing_angle);
        assert!(
            !report.passed
                && report
                    .findings
                    .iter()
                    .any(|f| f.rule == OwORule::Rule3ZeroNinetyDegreeBends),
            "expected corner angle {failing_angle} deg to fail Rule 3"
        );
    }

    for passing_angle in [130.0, 135.0, 180.0] {
        let report = lint_corner_angle(passing_angle);
        assert!(
            report.passed,
            "expected corner angle {passing_angle} deg to pass Rule 3, got {:?}",
            report.findings
        );
    }

    let mut t_design = common::build_compliant_design();
    t_design.tracks.clear();
    t_design.tracks.push(TrackSegment {
        start: PointMm::new(20.0, 30.0),
        end: PointMm::new(40.0, 30.0),
        width_mm: 0.15,
        layer: CopperLayer::FrontCu,
        net: "DISPLAY_QSPI_CLOCK".to_owned(),
    });
    t_design.tracks.push(TrackSegment {
        start: PointMm::new(30.0, 30.0),
        end: PointMm::new(30.0, 35.0),
        width_mm: 0.15,
        layer: CopperLayer::FrontCu,
        net: "DISPLAY_QSPI_CLOCK".to_owned(),
    });
    let t_report = lint_design(&t_design, &config);
    assert!(
        t_report
            .findings
            .iter()
            .any(|f| f.code == "RULE3_UNCHAMFERED_T_JUNCTION")
    );

    let mut x_design = common::build_compliant_design();
    x_design.tracks.clear();
    x_design.tracks.push(TrackSegment {
        start: PointMm::new(20.0, 30.0),
        end: PointMm::new(40.0, 30.0),
        width_mm: 0.15,
        layer: CopperLayer::FrontCu,
        net: "DISPLAY_QSPI_CLOCK".to_owned(),
    });
    x_design.tracks.push(TrackSegment {
        start: PointMm::new(30.0, 25.0),
        end: PointMm::new(30.0, 35.0),
        width_mm: 0.15,
        layer: CopperLayer::FrontCu,
        net: "DISPLAY_QSPI_CLOCK".to_owned(),
    });
    let x_report = lint_design(&x_design, &config);
    assert!(
        x_report
            .findings
            .iter()
            .any(|f| f.code == "RULE3_CROSSING_SHARP_JUNCTION")
    );
    Ok(())
}

#[test]
fn rule_4_rejects_l2_gnd_slot_and_rf_keepout_intrusions() -> TestResult {
    let config = LintConfig::owo_defaults();

    let mut l2_slot = common::build_compliant_design();
    l2_slot.tracks.push(TrackSegment {
        start: PointMm::new(20.0, 20.0),
        end: PointMm::new(35.0, 20.0),
        width_mm: 0.15,
        layer: CopperLayer::Inner1Cu,
        net: "DISPLAY_QSPI_CLOCK".to_owned(),
    });
    assert!(
        lint_design(&l2_slot, &config)
            .findings
            .iter()
            .any(|f| f.rule == OwORule::Rule4StackupPlanesAndKeepouts)
    );

    let mut rf_track = common::build_compliant_design();
    rf_track.tracks.push(TrackSegment {
        start: PointMm::new(4.0, 15.0),
        end: PointMm::new(12.0, 15.0),
        width_mm: 0.15,
        layer: CopperLayer::FrontCu,
        net: "DISPLAY_QSPI_CLOCK".to_owned(),
    });
    assert!(
        lint_design(&rf_track, &config)
            .findings
            .iter()
            .any(|f| f.code == "RULE4_KEEPOUT_TRACK_INTRUSION")
    );

    let mut rf_via = common::build_compliant_design();
    rf_via.vias.push(ViaDef {
        at: PointMm::new(5.0, 20.0),
        size_mm: 0.55,
        drill_mm: 0.30,
        layers: (CopperLayer::BackCu, CopperLayer::FrontCu),
        net: "GND".to_owned(),
    });
    assert!(
        lint_design(&rf_via, &config)
            .findings
            .iter()
            .any(|f| f.code == "RULE4_KEEPOUT_VIA_INTRUSION")
    );

    let mut rf_zone = common::build_compliant_design();
    rf_zone.zones.push(CopperZone {
        name: Some("BAD_POUR".to_owned()),
        net: "SYSTEM_3V3".to_owned(),
        layer: CopperLayer::Inner2Cu,
        priority: 1,
        clearance_mm: 0.2,
        min_thickness_mm: 0.1,
        polygon: RectMm::new(0.5, 12.0, 15.0, 30.0).to_polygon(),
        filled_polygons: Vec::new(),
    });
    assert!(
        lint_design(&rf_zone, &config)
            .findings
            .iter()
            .any(|f| f.code == "RULE4_KEEPOUT_POUR_INTRUSION")
    );
    Ok(())
}

#[test]
fn rule_4_rotated_y_down_pad_thruhole_and_footprint_keepouts() -> TestResult {
    let config = LintConfig::owo_defaults();

    // Place a 90-degree rotated 0603 at (5.0, 9.6): in KiCad Y-down CCW, local pad (-0.8, 0) maps to (5.0, 10.4)
    // with half-width 0.45 mm reaching y = 10.85 > 10.5 (inside RF keepout [0..9.5, 10.5..33.5]).
    let mut rotated_pad = common::build_compliant_design();
    if let Some(r1) = rotated_pad.components.get_mut("R1") {
        r1.pcb_position = PointMm::new(5.0, 9.6);
        r1.pcb_angle_deg = 90.0;
    }
    assert!(
        lint_design(&rotated_pad, &config)
            .findings
            .iter()
            .any(|f| f.code == "RULE4_KEEPOUT_PAD_INTRUSION")
    );

    // ThruHole pad on a FrontCu footprint must still be caught by an Inner1Cu-only keepout.
    let mut th_design = common::build_compliant_design();
    let mut th_pads = BTreeMap::new();
    th_pads.insert(
        "1".to_owned(),
        PadDef {
            number: "1".to_owned(),
            kind: PadKind::ThruHole,
            shape: PadShape::Circle,
            at: PointMm::new(0.0, 0.0),
            angle_deg: 0.0,
            size_x_mm: 1.5,
            size_y_mm: 1.5,
            drill_mm: Some(0.8),
            layers: vec!["*.Cu".to_owned(), "*.Mask".to_owned()],
        },
    );
    th_design.footprints.insert(
        format!("{OWO_CUSTOM_LIBRARY_NAME}:TH_PIN"),
        FootprintDef {
            library: OWO_CUSTOM_LIBRARY_NAME.to_owned(),
            name: "TH_PIN".to_owned(),
            description: "Synthetic TH pin".to_owned(),
            courtyard: Some(RectMm::new(-1.0, -1.0, 1.0, 1.0)),
            model_3d_path: None,
            pads: th_pads,
        },
    );
    if let Some(r2) = th_design.components.get_mut("R2") {
        r2.footprint_name = "TH_PIN".to_owned();
        r2.pcb_position = PointMm::new(5.0, 20.0);
    }
    th_design.keepouts.clear();
    let mut inner_only = BTreeSet::new();
    inner_only.insert(CopperLayer::Inner1Cu);
    th_design.keepouts.push(KeepoutZone {
        name: "INNER_ONLY_KEEPOUT".to_owned(),
        layers: inner_only,
        disallow_tracks: true,
        disallow_vias: true,
        disallow_pads: true,
        disallow_copperpour: true,
        disallow_footprints: false,
        polygon: RectMm::new(0.0, 10.5, 9.5, 33.5).to_polygon(),
    });
    assert!(
        lint_design(&th_design, &config)
            .findings
            .iter()
            .any(|f| f.code == "RULE4_KEEPOUT_PAD_INTRUSION")
    );

    // disallow_footprints catches courtyard overlapping keepout even when origin is outside.
    let mut fp_ko = common::build_compliant_design();
    fp_ko.keepouts[0].disallow_footprints = true;
    fp_ko.keepouts[0].disallow_pads = false;
    if let Some(r1) = fp_ko.components.get_mut("R1") {
        r1.pcb_position = PointMm::new(10.5, 20.0);
    }
    assert!(
        lint_design(&fp_ko, &config)
            .findings
            .iter()
            .any(|f| f.code == "RULE4_KEEPOUT_FOOTPRINT_INTRUSION")
    );
    Ok(())
}

#[test]
fn rule_5_rejects_cryptic_net_names_like_amp_en() -> TestResult {
    let mut design = common::build_compliant_design();
    design.nets.insert(
        "AMP_EN".to_owned(),
        NetDef {
            name: "AMP_EN".to_owned(),
            net_class: None,
            is_power: false,
        },
    );
    let report = lint_design(&design, &LintConfig::owo_defaults());
    assert!(!report.passed);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule == OwORule::Rule5VerboseNaming && f.message.contains("AMP_EN"))
    );
    Ok(())
}

#[test]
fn rule_6_rejects_gplib_and_non_kiprjmod_library_tables() -> TestResult {
    let mut design = common::build_compliant_design();
    if let Some(r1) = design.components.get_mut("R1") {
        r1.library = "GPLIB_RESISTORS".to_owned();
    }
    design.sym_lib_table.push(LibraryTableEntry {
        name: "GPLIB_RESISTORS".to_owned(),
        lib_type: "KiCad".to_owned(),
        uri: "/opt/vendor/gplib.kicad_sym".to_owned(),
        options: String::new(),
        description: "Foreign library".to_owned(),
    });
    let report = lint_design(&design, &LintConfig::owo_defaults());
    assert!(!report.passed);
    let rule6_count = report
        .findings
        .iter()
        .filter(|f| f.rule == OwORule::Rule6CustomLibraryPurity)
        .count();
    assert!(rule6_count >= 2);
    Ok(())
}

#[test]
fn rule_7_rejects_passive_bom_sku_overflow() -> TestResult {
    let design = common::build_compliant_design();
    let mut config = LintConfig::owo_defaults();
    // Compliant fixture uses 4 unique resistor SKUs (33R, 10K, 100K, 330K).
    config.max_resistor_skus = 2;

    let report = lint_design(&design, &config);
    assert!(!report.passed);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule == OwORule::Rule7BomConsolidation)
    );
    Ok(())
}

#[test]
fn rule_2_and_rule_4_edge_cases_meander_pad_keepout_and_finish() -> TestResult {
    let config = LintConfig::owo_defaults();

    let mut meander = common::build_compliant_design();
    meander.tracks.clear();
    let pts = [
        PointMm::new(20.0, 10.0),
        PointMm::new(20.0, 20.0),
        PointMm::new(21.0, 21.0),
        PointMm::new(22.0, 20.0),
        PointMm::new(22.0, 10.0),
    ];
    for pair in pts.windows(2) {
        meander.tracks.push(TrackSegment {
            start: pair[0],
            end: pair[1],
            width_mm: 0.15,
            layer: CopperLayer::FrontCu,
            net: "DISPLAY_QSPI_CLOCK".to_owned(),
        });
    }
    assert!(
        lint_design(&meander, &config)
            .findings
            .iter()
            .any(|f| f.code == "RULE2_EXCESSIVE_MEANDER")
    );

    let mut bad_board = common::build_compliant_design();
    if let Some(r1) = bad_board.components.get_mut("R1") {
        r1.pcb_position = PointMm::new(5.0, 20.0);
    }
    bad_board.board_finish.solder_mask_color = "Green".to_owned();
    bad_board.board_finish.copper_finish = "HASL".to_owned();
    bad_board.zones.clear();

    let b_report = lint_design(&bad_board, &config);
    assert!(
        b_report
            .findings
            .iter()
            .any(|f| f.code == "RULE4_KEEPOUT_PAD_INTRUSION")
    );
    assert!(
        b_report
            .findings
            .iter()
            .any(|f| f.code == "RULE4_FINISH_OR_STACKUP")
    );
    assert!(
        b_report
            .findings
            .iter()
            .any(|f| f.code == "RULE4_MISSING_L2_GND_PLANE")
    );
    Ok(())
}

#[test]
fn via_breakout_boundary_filled_pour_and_verbose_rail_do_not_false_positive() -> TestResult {
    let config = LintConfig::owo_defaults();

    // 1. Two orthogonal traces fanning out of a circular same-net via pass Rule 3.
    let mut via_design = common::build_compliant_design();
    via_design.tracks.clear();
    via_design.vias.push(ViaDef {
        at: PointMm::new(30.0, 30.0),
        size_mm: 0.60,
        drill_mm: 0.30,
        layers: (CopperLayer::FrontCu, CopperLayer::BackCu),
        net: "SYSTEM_3V3".to_owned(),
    });
    via_design.tracks.push(TrackSegment {
        start: PointMm::new(25.0, 30.0),
        end: PointMm::new(30.0, 30.0),
        width_mm: 0.25,
        layer: CopperLayer::FrontCu,
        net: "SYSTEM_3V3".to_owned(),
    });
    via_design.tracks.push(TrackSegment {
        start: PointMm::new(30.0, 30.0),
        end: PointMm::new(30.0, 35.0),
        width_mm: 0.25,
        layer: CopperLayer::FrontCu,
        net: "SYSTEM_3V3".to_owned(),
    });
    // Collinear overlapping straight segments (0 deg) are not a T-junction.
    via_design.tracks.push(TrackSegment {
        start: PointMm::new(25.0, 20.0),
        end: PointMm::new(35.0, 20.0),
        width_mm: 0.15,
        layer: CopperLayer::FrontCu,
        net: "DISPLAY_QSPI_CLOCK".to_owned(),
    });
    via_design.tracks.push(TrackSegment {
        start: PointMm::new(30.0, 20.0),
        end: PointMm::new(38.0, 20.0),
        width_mm: 0.15,
        layer: CopperLayer::FrontCu,
        net: "DISPLAY_QSPI_CLOCK".to_owned(),
    });
    // KiCad-filled copper pour abutting keepout boundary flush at x = 9.5 mm (zero interior overlap) passes Rule 4.
    via_design.zones.push(CopperZone {
        name: Some("FLUSH_POUR".to_owned()),
        net: "SYSTEM_3V3".to_owned(),
        layer: CopperLayer::Inner2Cu,
        priority: 1,
        clearance_mm: 0.2,
        min_thickness_mm: 0.1,
        polygon: RectMm::new(0.0, 0.0, 70.0, 48.0).to_polygon(),
        filled_polygons: vec![RectMm::new(9.5, 10.5, 65.0, 33.5).to_polygon()],
    });
    // Verbose qualified rail RP2040_CORE_1V1_DVDD passes Rule 5.
    via_design.nets.insert(
        "RP2040_CORE_1V1_DVDD".to_owned(),
        NetDef {
            name: "RP2040_CORE_1V1_DVDD".to_owned(),
            net_class: None,
            is_power: true,
        },
    );
    let ok_report = lint_design(&via_design, &config);
    assert!(
        ok_report.passed,
        "expected via breakout, collinear continuation, boundary-flush filled pour, and verbose 1V1_DVDD to pass, got: {:?}",
        ok_report.findings
    );

    // 2. Bare terse 1V1_DVDD and an interior-overlapping filled pour MUST still fail RED.
    via_design.nets.insert(
        "1V1_DVDD".to_owned(),
        NetDef {
            name: "1V1_DVDD".to_owned(),
            net_class: None,
            is_power: true,
        },
    );
    via_design.zones.push(CopperZone {
        name: Some("INTRUDING_FILLED_POUR".to_owned()),
        net: "SYSTEM_3V3".to_owned(),
        layer: CopperLayer::Inner2Cu,
        priority: 1,
        clearance_mm: 0.2,
        min_thickness_mm: 0.1,
        polygon: RectMm::new(0.0, 0.0, 70.0, 48.0).to_polygon(),
        filled_polygons: vec![RectMm::new(8.5, 12.0, 20.0, 30.0).to_polygon()],
    });
    let fail_report = lint_design(&via_design, &config);
    assert!(!fail_report.passed);
    assert!(
        fail_report
            .findings
            .iter()
            .any(|f| f.code == "RULE5_CRYPTIC_NET_NAME" && f.message.contains("1V1_DVDD"))
    );
    assert!(
        fail_report
            .findings
            .iter()
            .any(|f| f.code == "RULE4_KEEPOUT_POUR_INTRUSION")
    );

    // 3. Identical keepout & filled pour polygons (100% overlap) MUST fail Rule 4 RED.
    let mut identical_design = common::build_compliant_design();
    identical_design.zones.push(CopperZone {
        name: Some("IDENTICAL_TO_KEEPOUT".to_owned()),
        net: "SYSTEM_3V3".to_owned(),
        layer: CopperLayer::Inner2Cu,
        priority: 1,
        clearance_mm: 0.2,
        min_thickness_mm: 0.1,
        polygon: RectMm::new(0.0, 0.0, 70.0, 48.0).to_polygon(),
        filled_polygons: vec![RectMm::new(0.0, 10.5, 9.5, 33.5).to_polygon()],
    });
    let identical_report = lint_design(&identical_design, &config);
    assert!(
        identical_report
            .findings
            .iter()
            .any(|f| f.code == "RULE4_KEEPOUT_POUR_INTRUSION"),
        "identical keepout & filled pour must fail Rule 4 RED"
    );

    // 4. Concave identical L-polygons strictly overlap, while flush-touching disjoint rectangles do not.
    let l_poly = vec![
        PointMm::new(0.0, 0.0),
        PointMm::new(10.0, 0.0),
        PointMm::new(10.0, 3.0),
        PointMm::new(3.0, 3.0),
        PointMm::new(3.0, 10.0),
        PointMm::new(0.0, 10.0),
    ];
    assert!(owo_cad_core::units::polygons_strictly_overlap(
        &l_poly, &l_poly
    ));
    let flush_a = RectMm::new(0.0, 0.0, 5.0, 5.0).to_polygon();
    let flush_b = RectMm::new(5.0, 0.0, 10.0, 5.0).to_polygon();
    assert!(!owo_cad_core::units::polygons_strictly_overlap(
        &flush_a, &flush_b
    ));

    // 5. Via-rim 90-deg corner (protruding past circular via pad), 0.8-deg acute T-junction,
    //    and qualified `BOARD_3V3_SYS` MUST all fail RED.
    let mut edge_design = common::build_compliant_design();
    edge_design.vias.push(ViaDef {
        at: PointMm::new(40.0, 30.0),
        size_mm: 0.6,
        drill_mm: 0.3,
        layers: (CopperLayer::FrontCu, CopperLayer::BackCu),
        net: "SYSTEM_3V3".to_owned(),
    });
    // Corner at x = 40.25 (0.25 mm from via center, radius = 0.30, trace half-width = 0.125 -> inner = 0.175).
    edge_design.tracks.push(TrackSegment {
        start: PointMm::new(40.25, 30.0),
        end: PointMm::new(45.0, 30.0),
        width_mm: 0.25,
        layer: CopperLayer::FrontCu,
        net: "SYSTEM_3V3".to_owned(),
    });
    edge_design.tracks.push(TrackSegment {
        start: PointMm::new(40.25, 30.0),
        end: PointMm::new(40.25, 35.0),
        width_mm: 0.25,
        layer: CopperLayer::FrontCu,
        net: "SYSTEM_3V3".to_owned(),
    });
    // 0.8-deg acute branch from mid-segment (tan(0.8 deg) * 20 mm ~= 0.279 mm).
    edge_design.tracks.push(TrackSegment {
        start: PointMm::new(20.0, 22.0),
        end: PointMm::new(50.0, 22.0),
        width_mm: 0.15,
        layer: CopperLayer::FrontCu,
        net: "DISPLAY_QSPI_CLOCK".to_owned(),
    });
    edge_design.tracks.push(TrackSegment {
        start: PointMm::new(30.0, 22.0),
        end: PointMm::new(50.0, 22.279),
        width_mm: 0.15,
        layer: CopperLayer::FrontCu,
        net: "DISPLAY_QSPI_CLOCK".to_owned(),
    });
    edge_design.nets.insert(
        "BOARD_3V3_SYS".to_owned(),
        NetDef {
            name: "BOARD_3V3_SYS".to_owned(),
            net_class: None,
            is_power: true,
        },
    );
    let edge_report = lint_design(&edge_design, &config);
    assert!(
        edge_report
            .findings
            .iter()
            .any(|f| f.code == "RULE3_SHARP_TRACE_CORNER"),
        "via-rim protruding 90-deg corner must fail RED"
    );
    assert!(
        edge_report
            .findings
            .iter()
            .any(|f| f.code == "RULE3_UNCHAMFERED_T_JUNCTION"),
        "0.8-deg acute T-junction acid trap must fail RED"
    );
    assert!(
        edge_report
            .findings
            .iter()
            .any(|f| f.code == "RULE5_CRYPTIC_NET_NAME" && f.message.contains("BOARD_3V3_SYS")),
        "BOARD_3V3_SYS must still fail Rule 5 RED"
    );
    Ok(())
}

//! Live `kicad-cli 10.0.8` end-to-end integration test (`#[ignore]` in headless CI without KiCad;
//! run locally with `OWO_RUN_LIVE_KICAD_TESTS=1 cargo test -p owo-kicad-compiler --locked -- --ignored --nocapture`).

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::ffi::OsString;
use std::fs;
use std::path::PathBuf;
use std::time::Duration;

use owo_cad_core::emit::emit_project_bundle;
use owo_cad_core::ir::{
    BoardFinish, ComponentInstance, CopperLayer, CopperZone, DesignIr, DrcConfig, FootprintDef,
    LibraryTableEntry, NetDef, OWO_CUSTOM_LIBRARY_NAME, PadDef, PadKind, PadShape, PinDirection,
    SymbolDef, SymbolPinDef, TrackSegment, ViaDef,
};
use owo_cad_core::units::{PointMm, RectMm};
use owo_cad_fs::{
    ProcessSpec, StagedTempDir, atomic_write_private, resolve_staging_root, run_isolated_process,
};
use owo_kicad_compiler::{
    BomExportOptions, BomMountType, BomRow, FabNotesSpec, KicadRunner, KicadRunnerConfig,
    PcbWayCamRequest, RenderBoardOptions,
};

/// Shared result alias for live integration tests (`RULE-025`, zero `unwrap`/`expect`).
type TestResult = Result<(), Box<dyn Error>>;

/// Returns the workspace root derived strictly from `CARGO_MANIFEST_DIR`.
fn repo_root() -> Result<PathBuf, Box<dyn Error>> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let root = manifest_dir
        .ancestors()
        .nth(2)
        .ok_or("CARGO_MANIFEST_DIR missing workspace root ancestor")?;
    Ok(root.to_path_buf())
}

/// Returns the `hardware/cad-mcp` workspace root derived strictly from `CARGO_MANIFEST_DIR`.
fn workspace_root() -> Result<PathBuf, Box<dyn Error>> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let root = manifest_dir
        .ancestors()
        .nth(2)
        .ok_or("CARGO_MANIFEST_DIR missing workspace root ancestor")?;
    Ok(root.to_path_buf())
}

/// Builds a minimal 4-layer OwO-compliant `DesignIr` with SMT resistor `R1`, Hybrid `GCT USB4105-GF-A` `J1`,
/// THT 2-pin header `J2`, routed copper tracks, and an `In1.Cu` `GND` copper zone.
fn build_minimal_four_layer_live_design() -> DesignIr {
    let mut design = DesignIr::new("owo-live-test");
    design.revision = "V3-LIVE".to_owned();
    design.board_finish = BoardFinish::owo_black_and_gold();
    design.drc_rules = DrcConfig::default();
    design.board_outline = RectMm::new(0.0, 0.0, 40.0, 30.0).to_polygon();

    // Library tables pointing to local project files inside the staged directory.
    design.sym_lib_table = vec![LibraryTableEntry {
        name: OWO_CUSTOM_LIBRARY_NAME.to_owned(),
        lib_type: "KiCad".to_owned(),
        uri: format!("${{KIPRJMOD}}/{OWO_CUSTOM_LIBRARY_NAME}.kicad_sym"),
        options: String::new(),
        description: "Synthetic live-test OwO custom symbols".to_owned(),
    }];
    design.fp_lib_table = vec![LibraryTableEntry {
        name: OWO_CUSTOM_LIBRARY_NAME.to_owned(),
        lib_type: "KiCad".to_owned(),
        uri: format!("${{KIPRJMOD}}/{OWO_CUSTOM_LIBRARY_NAME}.pretty"),
        options: String::new(),
        description: "Synthetic live-test OwO custom footprints".to_owned(),
    }];

    // Two-pin passive symbol helper (both pins Passive so KiCad ERC passes with 0 errors without PWR_FLAG).
    let make_two_pin_sym = |name: &str, prefix: &str, val: &str, fp: &str, mpn: &str, mfr: &str| {
        let mut pins = BTreeMap::new();
        pins.insert(
            "1".to_owned(),
            SymbolPinDef {
                number: "1".to_owned(),
                name: "P1".to_owned(),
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
                name: "P2".to_owned(),
                direction: PinDirection::Passive,
                at: PointMm::new(2.54, 0.0),
                angle_deg: 180.0,
                length_mm: 2.54,
            },
        );
        SymbolDef {
            library: OWO_CUSTOM_LIBRARY_NAME.to_owned(),
            name: name.to_owned(),
            reference_prefix: prefix.to_owned(),
            default_value: val.to_owned(),
            footprint: format!("{OWO_CUSTOM_LIBRARY_NAME}:{fp}"),
            datasheet: "~".to_owned(),
            description: format!("Live test {name}"),
            mpn: Some(mpn.to_owned()),
            manufacturer: Some(mfr.to_owned()),
            is_power: false,
            in_bom: true,
            on_board: true,
            in_pos_files: true,
            pins,
        }
    };

    design.symbols.insert(
        "RESISTOR_0603".to_owned(),
        make_two_pin_sym(
            "RESISTOR_0603",
            "R",
            "10k",
            "SMD_0603_METRIC_1608",
            "RC0603FR-0710KL",
            "Yageo",
        ),
    );
    design.symbols.insert(
        "USB4105_HYBRID".to_owned(),
        make_two_pin_sym(
            "USB4105_HYBRID",
            "J",
            "USB4105-GF-A",
            "GCT_USB4105_GF_A_HYBRID",
            "USB4105-GF-A",
            "GCT",
        ),
    );
    design.symbols.insert(
        "HEADER_THT_2P".to_owned(),
        make_two_pin_sym(
            "HEADER_THT_2P",
            "J",
            "HEADER_2P",
            "PTH_HEADER_2P",
            "829-22-005-20-001101",
            "Mill-Max",
        ),
    );

    // 1. SMT 0603 resistor footprint.
    let mut smd_pads = BTreeMap::new();
    smd_pads.insert(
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
    smd_pads.insert(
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
    design.footprints.insert(
        "SMD_0603_METRIC_1608".to_owned(),
        FootprintDef {
            library: OWO_CUSTOM_LIBRARY_NAME.to_owned(),
            name: "SMD_0603_METRIC_1608".to_owned(),
            description: "0603 SMD resistor".to_owned(),
            courtyard: Some(RectMm::new(-1.5, -0.75, 1.5, 0.75)),
            model_3d_path: None,
            pads: smd_pads,
        },
    );

    // 2. Hybrid GCT USB4105-GF-A footprint (SMD signal pad + THT paste-in-hole shield tab).
    let mut hybrid_pads = BTreeMap::new();
    hybrid_pads.insert(
        "1".to_owned(),
        PadDef {
            number: "1".to_owned(),
            kind: PadKind::Smd,
            shape: PadShape::RoundRect,
            at: PointMm::new(-2.0, 0.0),
            angle_deg: 0.0,
            size_x_mm: 1.0,
            size_y_mm: 1.4,
            drill_mm: None,
            layers: vec!["F.Cu".to_owned(), "F.Mask".to_owned(), "F.Paste".to_owned()],
        },
    );
    hybrid_pads.insert(
        "2".to_owned(),
        PadDef {
            number: "2".to_owned(),
            kind: PadKind::ThruHole,
            shape: PadShape::Circle,
            at: PointMm::new(2.0, 0.0),
            angle_deg: 0.0,
            size_x_mm: 1.8,
            size_y_mm: 1.8,
            drill_mm: Some(1.0),
            layers: vec!["*.Cu".to_owned(), "*.Mask".to_owned()],
        },
    );
    design.footprints.insert(
        "GCT_USB4105_GF_A_HYBRID".to_owned(),
        FootprintDef {
            library: OWO_CUSTOM_LIBRARY_NAME.to_owned(),
            name: "GCT_USB4105_GF_A_HYBRID".to_owned(),
            description: "Hybrid SMD+THT USB4105-GF-A".to_owned(),
            courtyard: Some(RectMm::new(-3.5, -1.5, 3.5, 1.5)),
            model_3d_path: None,
            pads: hybrid_pads,
        },
    );

    // 3. THT 2-pin header footprint.
    let mut tht_pads = BTreeMap::new();
    tht_pads.insert(
        "1".to_owned(),
        PadDef {
            number: "1".to_owned(),
            kind: PadKind::ThruHole,
            shape: PadShape::Circle,
            at: PointMm::new(-1.27, 0.0),
            angle_deg: 0.0,
            size_x_mm: 1.7,
            size_y_mm: 1.7,
            drill_mm: Some(1.0),
            layers: vec!["*.Cu".to_owned(), "*.Mask".to_owned()],
        },
    );
    tht_pads.insert(
        "2".to_owned(),
        PadDef {
            number: "2".to_owned(),
            kind: PadKind::ThruHole,
            shape: PadShape::Circle,
            at: PointMm::new(1.27, 0.0),
            angle_deg: 0.0,
            size_x_mm: 1.7,
            size_y_mm: 1.7,
            drill_mm: Some(1.0),
            layers: vec!["*.Cu".to_owned(), "*.Mask".to_owned()],
        },
    );
    design.footprints.insert(
        "PTH_HEADER_2P".to_owned(),
        FootprintDef {
            library: OWO_CUSTOM_LIBRARY_NAME.to_owned(),
            name: "PTH_HEADER_2P".to_owned(),
            description: "2-pin THT header".to_owned(),
            courtyard: Some(RectMm::new(-2.5, -1.5, 2.5, 1.5)),
            model_3d_path: None,
            pads: tht_pads,
        },
    );

    // Nets: `GND` and `SIGNAL_PULLDOWN` (both connected across all 3 parts).
    design.nets.insert(
        "GND".to_owned(),
        NetDef {
            name: "GND".to_owned(),
            net_class: None,
            is_power: true,
        },
    );
    design.nets.insert(
        "SIGNAL_PULLDOWN".to_owned(),
        NetDef {
            name: "SIGNAL_PULLDOWN".to_owned(),
            net_class: None,
            is_power: false,
        },
    );

    let make_pins = |net1: &str, net2: &str| {
        let mut pins = BTreeMap::new();
        pins.insert("1".to_owned(), net1.to_owned());
        pins.insert("2".to_owned(), net2.to_owned());
        pins
    };

    design.components.insert(
        "R1".to_owned(),
        ComponentInstance {
            refdes: "R1".to_owned(),
            library: OWO_CUSTOM_LIBRARY_NAME.to_owned(),
            symbol_name: "RESISTOR_0603".to_owned(),
            footprint_library: OWO_CUSTOM_LIBRARY_NAME.to_owned(),
            footprint_name: "SMD_0603_METRIC_1608".to_owned(),
            value: "10k".to_owned(),
            mpn: Some("RC0603FR-0710KL".to_owned()),
            manufacturer: Some("Yageo".to_owned()),
            dnp: false,
            in_bom: true,
            on_board: true,
            sch_position: PointMm::new(50.8, 50.8),
            sch_angle_deg: 0.0,
            pcb_position: PointMm::new(10.0, 15.0),
            pcb_angle_deg: 0.0,
            pcb_layer: CopperLayer::FrontCu,
            pin_nets: make_pins("SIGNAL_PULLDOWN", "GND"),
            no_connect_pins: BTreeSet::new(),
            properties: BTreeMap::new(),
        },
    );
    design.components.insert(
        "J1".to_owned(),
        ComponentInstance {
            refdes: "J1".to_owned(),
            library: OWO_CUSTOM_LIBRARY_NAME.to_owned(),
            symbol_name: "USB4105_HYBRID".to_owned(),
            footprint_library: OWO_CUSTOM_LIBRARY_NAME.to_owned(),
            footprint_name: "GCT_USB4105_GF_A_HYBRID".to_owned(),
            value: "USB4105-GF-A".to_owned(),
            mpn: Some("USB4105-GF-A".to_owned()),
            manufacturer: Some("GCT".to_owned()),
            dnp: false,
            in_bom: true,
            on_board: true,
            sch_position: PointMm::new(76.2, 50.8),
            sch_angle_deg: 0.0,
            pcb_position: PointMm::new(20.0, 15.0),
            pcb_angle_deg: 0.0,
            pcb_layer: CopperLayer::FrontCu,
            pin_nets: make_pins("SIGNAL_PULLDOWN", "GND"),
            no_connect_pins: BTreeSet::new(),
            properties: BTreeMap::new(),
        },
    );
    design.components.insert(
        "J2".to_owned(),
        ComponentInstance {
            refdes: "J2".to_owned(),
            library: OWO_CUSTOM_LIBRARY_NAME.to_owned(),
            symbol_name: "HEADER_THT_2P".to_owned(),
            footprint_library: OWO_CUSTOM_LIBRARY_NAME.to_owned(),
            footprint_name: "PTH_HEADER_2P".to_owned(),
            value: "HEADER_2P".to_owned(),
            mpn: Some("829-22-005-20-001101".to_owned()),
            manufacturer: Some("Mill-Max".to_owned()),
            dnp: false,
            in_bom: true,
            on_board: true,
            sch_position: PointMm::new(101.6, 50.8),
            sch_angle_deg: 0.0,
            pcb_position: PointMm::new(30.0, 15.0),
            pcb_angle_deg: 0.0,
            pcb_layer: CopperLayer::FrontCu,
            pin_nets: make_pins("SIGNAL_PULLDOWN", "GND"),
            no_connect_pins: BTreeSet::new(),
            properties: BTreeMap::new(),
        },
    );

    // Route `SIGNAL_PULLDOWN` on F.Cu across R1.1 (9.2, 15.0) -> J1.1 (18.0, 15.0) -> J2.1 (28.73, 15.0)
    // going above the pads with clean 45-degree miters so nothing shorts GND pads.
    design.tracks.push(TrackSegment {
        net: "SIGNAL_PULLDOWN".to_owned(),
        layer: CopperLayer::FrontCu,
        width_mm: 0.25,
        start: PointMm::new(9.2, 15.0),
        end: PointMm::new(9.2, 11.0),
    });
    design.tracks.push(TrackSegment {
        net: "SIGNAL_PULLDOWN".to_owned(),
        layer: CopperLayer::FrontCu,
        width_mm: 0.25,
        start: PointMm::new(9.2, 11.0),
        end: PointMm::new(10.2, 10.0),
    });
    design.tracks.push(TrackSegment {
        net: "SIGNAL_PULLDOWN".to_owned(),
        layer: CopperLayer::FrontCu,
        width_mm: 0.25,
        start: PointMm::new(10.2, 10.0),
        end: PointMm::new(17.0, 10.0),
    });
    design.tracks.push(TrackSegment {
        net: "SIGNAL_PULLDOWN".to_owned(),
        layer: CopperLayer::FrontCu,
        width_mm: 0.25,
        start: PointMm::new(17.0, 10.0),
        end: PointMm::new(18.0, 11.0),
    });
    design.tracks.push(TrackSegment {
        net: "SIGNAL_PULLDOWN".to_owned(),
        layer: CopperLayer::FrontCu,
        width_mm: 0.25,
        start: PointMm::new(18.0, 11.0),
        end: PointMm::new(18.0, 15.0),
    });
    design.tracks.push(TrackSegment {
        net: "SIGNAL_PULLDOWN".to_owned(),
        layer: CopperLayer::FrontCu,
        width_mm: 0.25,
        start: PointMm::new(18.0, 11.0),
        end: PointMm::new(19.0, 10.0),
    });
    design.tracks.push(TrackSegment {
        net: "SIGNAL_PULLDOWN".to_owned(),
        layer: CopperLayer::FrontCu,
        width_mm: 0.25,
        start: PointMm::new(19.0, 10.0),
        end: PointMm::new(27.73, 10.0),
    });
    design.tracks.push(TrackSegment {
        net: "SIGNAL_PULLDOWN".to_owned(),
        layer: CopperLayer::FrontCu,
        width_mm: 0.25,
        start: PointMm::new(27.73, 10.0),
        end: PointMm::new(28.73, 11.0),
    });
    design.tracks.push(TrackSegment {
        net: "SIGNAL_PULLDOWN".to_owned(),
        layer: CopperLayer::FrontCu,
        width_mm: 0.25,
        start: PointMm::new(28.73, 11.0),
        end: PointMm::new(28.73, 15.0),
    });

    // Drop a GND stitching via from R1.2 (10.8, 15.0) into the `In1.Cu` GND zone (J1.2 and J2.2 are THT and connect directly to In1.Cu).
    design.tracks.push(TrackSegment {
        net: "GND".to_owned(),
        layer: CopperLayer::FrontCu,
        width_mm: 0.30,
        start: PointMm::new(10.8, 15.0),
        end: PointMm::new(10.8, 18.0),
    });
    design.vias.push(ViaDef {
        net: "GND".to_owned(),
        at: PointMm::new(10.8, 18.0),
        size_mm: 0.6,
        drill_mm: 0.3,
        layers: (CopperLayer::FrontCu, CopperLayer::BackCu),
    });

    // Solid `In1.Cu` GND reference zone (unfilled in emitted PCB until `pcb drc --refill-zones --save-board` fills it!).
    design.zones.push(CopperZone {
        name: Some("L2_GND_PLANE".to_owned()),
        net: "GND".to_owned(),
        layer: CopperLayer::Inner1Cu,
        priority: 0,
        clearance_mm: 0.2,
        min_thickness_mm: 0.15,
        polygon: RectMm::new(1.0, 1.0, 39.0, 29.0).to_polygon(),
        filled_polygons: Vec::new(),
    });

    design
}

#[test]
#[ignore = "Requires local kicad-cli 10.0.8; run with OWO_RUN_LIVE_KICAD_TESTS=1 cargo test -p owo-kicad-compiler --locked -- --ignored --nocapture"]
fn live_kicad_cli_10_0_8_end_to_end_and_validate_pcbway_package() -> TestResult {
    if std::env::var("OWO_RUN_LIVE_KICAD_TESTS").as_deref() != Ok("1") {
        return Ok(());
    }

    let ws_root = workspace_root()?;
    let repository_root = repo_root()?;
    let staging_root = resolve_staging_root(&ws_root)?;
    let staged = StagedTempDir::create(&staging_root, "live-kicad10")?;

    let project_dir = staged.path().join("project");
    let fp_dir = project_dir.join(format!("{OWO_CUSTOM_LIBRARY_NAME}.pretty"));
    fs::create_dir_all(&fp_dir)?;

    let design = build_minimal_four_layer_live_design();
    let bundle = emit_project_bundle(&design)?;

    let sch_path = atomic_write_private(
        &project_dir,
        "owo-live-test.kicad_sch",
        bundle.sch.as_bytes(),
    )?;
    let pcb_path = atomic_write_private(
        &project_dir,
        "owo-live-test.kicad_pcb",
        bundle.pcb.as_bytes(),
    )?;
    atomic_write_private(
        &project_dir,
        "owo-live-test.kicad_pro",
        bundle.pro.as_bytes(),
    )?;
    atomic_write_private(
        &project_dir,
        "owo-live-test.kicad_dru",
        bundle.dru.as_bytes(),
    )?;
    atomic_write_private(
        &project_dir,
        "sym-lib-table",
        bundle.sym_lib_table.as_bytes(),
    )?;
    atomic_write_private(&project_dir, "fp-lib-table", bundle.fp_lib_table.as_bytes())?;
    atomic_write_private(
        &project_dir,
        format!("{OWO_CUSTOM_LIBRARY_NAME}.kicad_sym"),
        bundle.sym_lib.as_bytes(),
    )?;
    for (fp_name, fp_sexpr) in &bundle.footprints {
        atomic_write_private(&fp_dir, format!("{fp_name}.kicad_mod"), fp_sexpr.as_bytes())?;
    }

    let runner = KicadRunner::discover(KicadRunnerConfig::for_workspace(&ws_root))?;
    let version = runner
        .version()
        .ok_or("discover() must populate verified KiCad version")?;
    assert_eq!(version.major, 10);

    // 1. Schematic ERC (0 errors) + Netlist + Raw BOM.
    let erc = runner.run_sch_erc(&sch_path)?;
    assert_eq!(erc.error_count(), 0, "expected 0 ERC errors, got: {erc:?}");

    let net_path = runner.export_sch_netlist(&sch_path, &staged.path().join("live.net"))?;
    assert!(fs::metadata(&net_path)?.len() > 0);

    let raw_bom_path = runner.export_bom_raw(
        &sch_path,
        &staged.path().join("raw-bom.csv"),
        &BomExportOptions::default(),
    )?;
    assert!(fs::metadata(&raw_bom_path)?.len() > 0);

    // 2. Read-only PCB DRC (must not mutate workspace PCB, returns no witness).
    let pcb_bytes_before = fs::read(&pcb_path)?;
    let drc_readonly = runner.run_pcb_drc(&pcb_path, false)?;
    assert_eq!(
        drc_readonly.report.error_count(),
        0,
        "expected 0 DRC errors (readonly), got: {:?}",
        drc_readonly.report
    );
    assert!(drc_readonly.refilled_board.is_none());
    assert_eq!(fs::read(&pcb_path)?, pcb_bytes_before);

    // 3. Save-board DRC refills `In1.Cu` GND zone and produces the `RefilledBoard` witness.
    let drc_saved = runner.run_pcb_drc(&pcb_path, true)?;
    assert_eq!(
        drc_saved.report.error_count(),
        0,
        "expected 0 DRC errors (save_board), got: {:?}",
        drc_saved.report
    );
    let witness = drc_saved
        .refilled_board
        .ok_or("expected RefilledBoard witness after save_board=true")?;
    let pcb_text_after = fs::read_to_string(&pcb_path)?;
    assert!(
        pcb_text_after.contains("filled_polygon"),
        "expected kicad-cli --refill-zones --save-board to populate filled_polygon in PCB"
    );

    // 4. STEP, GLB, Render, Stats, IPC-D-356.
    let step_path = runner.export_step(&witness, &staged.path().join("owo-live-test.step"))?;
    assert!(fs::metadata(&step_path)?.len() > 0);

    let glb_path = runner.export_glb(&witness, &staged.path().join("owo-live-test.glb"))?;
    assert!(fs::metadata(&glb_path)?.len() > 0);

    let render_path = runner.render_board(
        &witness,
        &staged.path().join("owo-live-test-top.png"),
        &RenderBoardOptions::default(),
    )?;
    assert!(fs::metadata(&render_path)?.len() > 0);

    let stats = runner.export_stats(&pcb_path)?;
    assert!(
        stats.raw.is_object(),
        "expected JSON object from pcb export stats"
    );

    let ipc_path = runner.export_ipcd356(&pcb_path, &staged.path().join("owo-live-test.d356"))?;
    assert!(fs::metadata(&ipc_path)?.len() > 0);

    // 5. Full PCBWay CAM export & validation against `validate_pcbway_package.py --pcb-only`!
    let release_root = staged.path().join("release-pcbway");
    let pcb_pcba_dir = release_root.join("01-pcb-pcba");
    let bom_rows = vec![
        BomRow {
            line_number: 1,
            designators: vec!["R1".to_owned()],
            manufacturer: "Yageo".to_owned(),
            mpn: "RC0603FR-0710KL".to_owned(),
            description: "10k 1% 50V 0603 Resistor".to_owned(),
            package: "0603".to_owned(),
            mount_type: BomMountType::Smt,
            supplier: "LCSC / DigiKey".to_owned(),
            supplier_pn: "C25804 / 311-10.0KHRCT-ND".to_owned(),
            dnp: false,
            remarks: String::new(),
        },
        BomRow {
            line_number: 2,
            designators: vec!["J1".to_owned()],
            manufacturer: "GCT".to_owned(),
            mpn: "USB4105-GF-A".to_owned(),
            description: "USB-C 16-Pin Mid-Mount Receptacle".to_owned(),
            package: "USB-C-16P-HYBRID".to_owned(),
            mount_type: BomMountType::Hybrid,
            supplier: "DigiKey / Mouser".to_owned(),
            supplier_pn: "2073-USB4105-GF-ACT-ND / 640-USB4105-GF-A".to_owned(),
            dnp: false,
            remarks: "Paste-in-hole shield tabs".to_owned(),
        },
        BomRow {
            line_number: 3,
            designators: vec!["J2".to_owned()],
            manufacturer: "Mill-Max".to_owned(),
            mpn: "829-22-005-20-001101".to_owned(),
            description: "2-Pin THT Header".to_owned(),
            package: "PTH-2P".to_owned(),
            mount_type: BomMountType::Tht,
            supplier: "DigiKey / Mouser".to_owned(),
            supplier_pn: "ED90351-ND / 575-8292200520001101".to_owned(),
            dnp: false,
            remarks: String::new(),
        },
    ];

    let cam = runner.export_pcbway_cam(
        &witness,
        &PcbWayCamRequest {
            prefix: "owo-live-v3".to_owned(),
            output_dir: pcb_pcba_dir,
            fab_notes: FabNotesSpec::owo_terminal_v3("V3-LIVE"),
            bom_rows,
            sch_path: Some(sch_path.clone()),
        },
    )?;

    let cpl_desigs: Vec<&str> = cam.cpl_rows.iter().map(|r| r.designator.as_str()).collect();
    assert_eq!(
        cpl_desigs,
        vec!["J1", "R1"],
        "CPL must retain Hybrid USB4105-GF-A (J1) + SMT R1 and strictly exclude THT J2"
    );
    for expected_entry in [
        "FAB-NOTES.txt",
        "owo-live-v3-PTH.DRL",
        "owo-live-v3.GBL",
        "owo-live-v3.GBO",
        "owo-live-v3.GBP",
        "owo-live-v3.GBS",
        "owo-live-v3.GKO",
        "owo-live-v3.GL2",
        "owo-live-v3.GL3",
        "owo-live-v3.GTL",
        "owo-live-v3.GTO",
        "owo-live-v3.GTP",
        "owo-live-v3.GTS",
    ] {
        assert!(
            cam.zip_entries.iter().any(|e| e == expected_entry),
            "missing expected PCBWay ZIP entry {expected_entry}; found {:?}",
            cam.zip_entries
        );
    }

    let validator_script =
        repository_root.join(".claude/skills/pcbway-package/scripts/validate_pcbway_package.py");
    let mut spec = ProcessSpec::new("/usr/bin/python3", Duration::from_secs(30));
    spec.args = vec![
        validator_script.into_os_string(),
        OsString::from("--pcb-only"),
        release_root.into_os_string(),
    ];
    spec.env_allowlist = vec![
        (OsString::from("PATH"), OsString::from("/usr/bin:/bin")),
        (OsString::from("LANG"), OsString::from("C.UTF-8")),
    ];
    let validation = run_isolated_process(&spec)?;
    let val_stdout = String::from_utf8_lossy(&validation.stdout);
    let val_stderr = String::from_utf8_lossy(&validation.stderr);
    assert!(
        validation.success(),
        "validate_pcbway_package.py --pcb-only failed:\nstdout:\n{val_stdout}\nstderr:\n{val_stderr}"
    );
    assert!(
        val_stdout.contains("GREEN:"),
        "expected GREEN banner from validate_pcbway_package.py, got:\n{val_stdout}"
    );
    assert!(
        !val_stdout.contains("WARN:"),
        "expected zero warnings from validate_pcbway_package.py, got:\n{val_stdout}"
    );

    println!(
        "LIVE kicad-cli {} verified: ERC=0 errors, DRC=0 errors, ZIP entries={:?}, CPL={:?}, validator={}",
        version.raw,
        cam.zip_entries,
        cpl_desigs,
        val_stdout.trim()
    );

    Ok(())
}

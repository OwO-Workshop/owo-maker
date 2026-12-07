//! TDD integration tests for KiCad 10 S-expression AST, UUIDv5, shared `DesignIr` emission, and round-trip parsing.

mod common;

use std::error::Error;

use owo_cad_core::emit::{
    emit_fp_lib_table, emit_kicad_dru, emit_kicad_mod, emit_kicad_pcb, emit_kicad_pro,
    emit_kicad_sch, emit_kicad_sym_lib, emit_project_bundle, emit_sym_lib_table,
};
use owo_cad_core::error::CadCoreError;
use owo_cad_core::ir::{
    CopperLayer, DesignIr, KICAD_MOD_VERSION, KICAD_PCB_VERSION, KICAD_SCH_VERSION,
    KICAD_SYM_VERSION, LibraryTableEntry, OWO_CUSTOM_LIBRARY_NAME, parse_kicad_netlist,
    parse_kicad_pcb, parse_kicad_sch, parse_lib_table,
};
use owo_cad_core::sexpr::{
    Sexpr, format_sexpr, format_sexpr_stream, parse_sexpr, parse_sexpr_stream,
};
use owo_cad_core::uuid5::{NAMESPACE_DNS, NAMESPACE_URL, owo_kicad_uuid, uuid_v5};

type TestResult = Result<(), Box<dyn Error>>;

#[test]
fn uuid_v5_matches_rfc_4122_and_is_deterministic() -> TestResult {
    // RFC 4122 / Python uuid.uuid5(uuid.NAMESPACE_DNS, "python.org") = 886313e1-3b8a-5372-9b90-0c9aee199e5d
    assert_eq!(
        uuid_v5(&NAMESPACE_DNS, "python.org"),
        "886313e1-3b8a-5372-9b90-0c9aee199e5d"
    );
    let first = uuid_v5(&NAMESPACE_URL, "owo-hardware:kicad10:root");
    let second = owo_kicad_uuid("root");
    assert_eq!(first, second);
    assert_eq!(first.len(), 36);
    assert_eq!(first.as_bytes().get(14).copied(), Some(b'5'));
    let variant = first.as_bytes().get(19).copied();
    assert!(matches!(
        variant,
        Some(b'8') | Some(b'9') | Some(b'a') | Some(b'b')
    ));
    Ok(())
}

#[test]
fn sexpr_parse_format_round_trip_is_byte_identical() -> TestResult {
    let input = r#"(kicad_sch
	(version 20250114)
	(generator "owo-cad-core")
	(property "Description" "Line1 \"quoted\" \\ backslash")
	(pts
		(xy 0 0)
		(xy 12.5 -4.25)
	)
)
"#;
    let ast_first = parse_sexpr(input)?;
    let formatted_first = format_sexpr(&ast_first);
    let ast_second = parse_sexpr(&formatted_first)?;
    let formatted_second = format_sexpr(&ast_second);

    assert!(ast_first.eq_ignoring_spans(&ast_second));
    assert_eq!(formatted_first, formatted_second);
    assert_eq!(ast_first.head(), Some("kicad_sch"));
    assert_eq!(ast_first.child_str("version"), Some("20250114"));
    Ok(())
}

#[test]
fn sexpr_stream_parses_kicad_dru_with_comments_and_reports_span_errors() -> TestResult {
    let dru = r#"
(version 1)
# PCBWay matte-black mask dam rule
(rule "PCBWay_Min_Track_Width"
	(constraint track_width (min 0.10mm))
)
"#;
    let forms = parse_sexpr_stream(dru)?;
    assert_eq!(forms.len(), 2);
    assert_eq!(forms[0].head(), Some("version"));
    assert_eq!(forms[1].head(), Some("rule"));
    let formatted = format_sexpr_stream(&forms);
    let reparsed = parse_sexpr_stream(&formatted)?;
    assert_eq!(forms.len(), reparsed.len());
    assert!(forms[1].eq_ignoring_spans(&reparsed[1]));

    let bad = "(kicad_pcb\n\t(version 20260206\n";
    let err = parse_sexpr(bad).err();
    match err {
        Some(CadCoreError::SexprParse { line, column, .. }) => {
            assert!(line >= 1);
            assert!(column >= 1);
        }
        other => return Err(format!("expected SexprParse error, got {other:?}").into()),
    }

    let trailing = "(a) (b)";
    assert!(matches!(
        parse_sexpr(trailing),
        Err(CadCoreError::SexprParse { .. })
    ));
    Ok(())
}

#[test]
fn shared_design_ir_emits_matched_kicad10_files_with_identical_uuid_paths() -> TestResult {
    let design = common::build_compliant_design();
    let bundle_a = emit_project_bundle(&design)?;
    let bundle_b = emit_project_bundle(&design)?;

    assert_eq!(bundle_a, bundle_b);

    let sch_ast = parse_sexpr(&bundle_a.sch)?;
    assert_eq!(sch_ast.head(), Some("kicad_sch"));
    assert_eq!(
        sch_ast.child_str("version"),
        Some(KICAD_SCH_VERSION.to_string().as_str())
    );

    let pcb_ast = parse_sexpr(&bundle_a.pcb)?;
    assert_eq!(pcb_ast.head(), Some("kicad_pcb"));
    assert_eq!(
        pcb_ast.child_str("version"),
        Some(KICAD_PCB_VERSION.to_string().as_str())
    );

    let sym_ast = parse_sexpr(&bundle_a.sym_lib)?;
    assert_eq!(sym_ast.head(), Some("kicad_symbol_lib"));
    assert_eq!(
        sym_ast.child_str("version"),
        Some(KICAD_SYM_VERSION.to_string().as_str())
    );

    let Some(fp_0603) = bundle_a.footprints.get("SMD_0603_METRIC_1608") else {
        return Err("missing emitted SMD_0603_METRIC_1608 .kicad_mod".into());
    };
    let mod_ast = parse_sexpr(fp_0603)?;
    assert_eq!(mod_ast.head(), Some("footprint"));
    assert_eq!(
        mod_ast.child_str("version"),
        Some(KICAD_MOD_VERSION.to_string().as_str())
    );

    let parsed_sch = parse_kicad_sch(&bundle_a.sch)?;
    let parsed_pcb = parse_kicad_pcb(&bundle_a.pcb)?;

    assert_eq!(parsed_sch.version, KICAD_SCH_VERSION);
    assert_eq!(parsed_pcb.version, KICAD_PCB_VERSION);
    assert_eq!(parsed_sch.components.len(), design.components.len());
    assert_eq!(parsed_pcb.footprints.len(), design.components.len());

    for (refdes, sch_comp) in &parsed_sch.components {
        let Some(pcb_fp) = parsed_pcb.footprints.get(refdes) else {
            return Err(format!("missing PCB footprint for schematic component {refdes}").into());
        };
        let expected_path = design.component_instance_path(refdes);
        assert_eq!(sch_comp.instance_path, expected_path);
        assert_eq!(pcb_fp.path.as_deref(), Some(expected_path.as_str()));
        assert_eq!(sch_comp.library, OWO_CUSTOM_LIBRARY_NAME);
        assert_eq!(pcb_fp.library, OWO_CUSTOM_LIBRARY_NAME);
    }

    let pro_json: serde_json::Value = serde_json::from_str(&bundle_a.pro)?;
    assert_eq!(
        pro_json["board"]["design_settings"]["rules"]["min_clearance"],
        serde_json::json!(0.10)
    );
    assert_eq!(
        pro_json["board"]["design_settings"]["rules"]["solder_mask_min_width"],
        serde_json::json!(0.127)
    );
    assert!(bundle_a.dru.contains("0.10mm"));
    assert!(bundle_a.dru.contains("0.30mm"));
    assert!(bundle_a.dru.contains("0.127mm"));
    assert!(bundle_a.dru.contains("ESP32_ANTENNA_KEEPOUT"));

    assert!(bundle_a.sym_lib_table.contains("${KIPRJMOD}"));
    assert!(bundle_a.fp_lib_table.contains("${KIPRJMOD}"));
    let parsed_sym_tbl = parse_lib_table(&bundle_a.sym_lib_table)?;
    let parsed_fp_tbl = parse_lib_table(&bundle_a.fp_lib_table)?;
    assert_eq!(parsed_sym_tbl.len(), 1);
    assert_eq!(parsed_fp_tbl.len(), 1);
    assert_eq!(parsed_sym_tbl[0].name, OWO_CUSTOM_LIBRARY_NAME);
    assert_eq!(parsed_fp_tbl[0].name, OWO_CUSTOM_LIBRARY_NAME);

    assert_eq!(emit_kicad_sch(&design)?, bundle_a.sch);
    assert_eq!(emit_kicad_pcb(&design)?, bundle_a.pcb);
    assert_eq!(emit_kicad_sym_lib(&design.symbols)?, bundle_a.sym_lib);
    assert_eq!(emit_kicad_pro(&design)?, bundle_a.pro);
    assert_eq!(emit_kicad_dru(&design), bundle_a.dru);
    if let Some(fp_def) = design
        .footprints
        .get("OwO-Custom-Parts:SMD_0603_METRIC_1608")
    {
        assert_eq!(emit_kicad_mod(fp_def)?, *fp_0603);
    }
    Ok(())
}

#[test]
fn round_trip_design_ir_from_emitted_kicad_files_preserves_connectivity_and_geometry() -> TestResult
{
    let original = common::build_compliant_design();
    let sch_text = emit_kicad_sch(&original)?;
    let pcb_text = emit_kicad_pcb(&original)?;

    let reconstructed = DesignIr::from_kicad_files(&sch_text, &pcb_text)?;

    assert_eq!(reconstructed.project_name, original.project_name);
    assert_eq!(reconstructed.components.len(), original.components.len());
    assert!(!reconstructed.footprints.is_empty());
    assert_eq!(reconstructed.tracks.len(), original.tracks.len());
    assert_eq!(reconstructed.arcs.len(), original.arcs.len());
    assert_eq!(reconstructed.vias.len(), original.vias.len());
    assert_eq!(reconstructed.zones.len(), original.zones.len());
    assert_eq!(reconstructed.keepouts.len(), original.keepouts.len());

    let Some(u1) = reconstructed.components.get("U1") else {
        return Err("missing U1 in reconstructed DesignIr".into());
    };
    assert_eq!(
        u1.pin_nets.get("3").map(String::as_str),
        Some("DISPLAY_QSPI_CLOCK")
    );
    assert!(u1.no_connect_pins.contains("7"));
    assert!(u1.no_connect_pins.contains("8"));
    assert!(u1.no_connect_pins.contains("9"));
    assert_eq!(reconstructed.board_finish.solder_mask_color, "Black");
    assert_eq!(reconstructed.board_finish.copper_finish, "ENIG");
    Ok(())
}

#[test]
fn pcb_emitter_rotates_and_flips_back_pads_and_rejects_bad_3d_model_uri() -> TestResult {
    let mut design = common::build_compliant_design();
    if let Some(r1) = design.components.get_mut("R1") {
        r1.pcb_layer = CopperLayer::BackCu;
        r1.pcb_angle_deg = 90.0;
    }
    let pcb_text = emit_kicad_pcb(&design)?;
    let parsed_pcb = parse_kicad_pcb(&pcb_text)?;
    let Some(r1_fp) = parsed_pcb.footprints.get("R1") else {
        return Err("missing R1 in parsed PCB".into());
    };
    assert_eq!(r1_fp.layer, CopperLayer::BackCu);
    assert!(
        r1_fp
            .pads
            .iter()
            .all(|pad| pad.layers.iter().any(|l| l == "B.Cu"))
    );
    assert!(pcb_text.contains("(at -0.8 0 90)"));

    if let Some(fp) = design
        .footprints
        .get_mut("OwO-Custom-Parts:SMD_0603_METRIC_1608")
    {
        fp.model_3d_path = Some("/opt/bad/model.step".to_owned());
    }
    assert!(matches!(
        emit_kicad_pcb(&design),
        Err(CadCoreError::InvalidLibraryUri { .. })
    ));
    Ok(())
}

#[test]
fn schematic_parser_resolves_mid_wire_junctions_and_hierarchical_sheets() -> TestResult {
    let root_sch = r#"(kicad_sch
	(version 20250114)
	(uuid "11111111-1111-5111-8111-111111111111")
	(lib_symbols
		(symbol "OwO-Custom-Parts:RESISTOR_0603_10K"
			(property "Reference" "R" (at 0 0 0) (effects (font (size 1.27 1.27))))
			(property "Value" "10k" (at 0 0 0) (effects (font (size 1.27 1.27))))
			(symbol "RESISTOR_0603_10K_1_1"
				(pin passive line (at -2.54 0 0) (length 2.54) (name "1" (effects (font (size 1.27 1.27)))) (number "1" (effects (font (size 1.27 1.27)))))
				(pin passive line (at 2.54 0 180) (length 2.54) (name "2" (effects (font (size 1.27 1.27)))) (number "2" (effects (font (size 1.27 1.27)))))
			)
		)
	)
	(symbol (lib_id "OwO-Custom-Parts:RESISTOR_0603_10K") (at 20 10 0) (uuid "aaaa")
		(property "Reference" "R1" (at 20 10 0) (effects (font (size 1.27 1.27))))
		(property "Value" "10k" (at 20 10 0) (effects (font (size 1.27 1.27))))
		(instances (project "MultiSheet" (path "/11111111-1111-5111-8111-111111111111" (reference "R1") (unit 1))))
	)
	(wire (pts (xy 10 10) (xy 30 10)))
	(junction (at 17.46 10))
	(global_label "SYSTEM_3V3" (at 10 10 0))
	(sheet (at 0 0) (size 10 10) (uuid "22222222-2222-5222-8222-222222222222")
		(property "Sheetname" "SubSheet" (at 0 0 0))
		(property "Sheetfile" "sub.kicad_sch" (at 0 0 0))
	)
)"#;
    let sub_sch = r#"(kicad_sch
	(version 20250114)
	(uuid "22222222-2222-5222-8222-222222222222")
	(lib_symbols
		(symbol "OwO-Custom-Parts:RESISTOR_0603_10K"
			(property "Reference" "R" (at 0 0 0) (effects (font (size 1.27 1.27))))
			(property "Value" "10k" (at 0 0 0) (effects (font (size 1.27 1.27))))
			(symbol "RESISTOR_0603_10K_1_1"
				(pin passive line (at -2.54 0 0) (length 2.54) (name "1" (effects (font (size 1.27 1.27)))) (number "1" (effects (font (size 1.27 1.27)))))
				(pin passive line (at 2.54 0 180) (length 2.54) (name "2" (effects (font (size 1.27 1.27)))) (number "2" (effects (font (size 1.27 1.27)))))
			)
		)
	)
	(symbol (lib_id "OwO-Custom-Parts:RESISTOR_0603_10K") (at 20 10 0) (uuid "bbbb")
		(property "Reference" "R2" (at 20 10 0) (effects (font (size 1.27 1.27))))
		(property "Value" "10k" (at 20 10 0) (effects (font (size 1.27 1.27))))
		(instances (project "MultiSheet" (path "/11111111-1111-5111-8111-111111111111/22222222-2222-5222-8222-222222222222" (reference "R2") (unit 1))))
	)
)"#;
    let pcb = r#"(kicad_pcb
	(version 20260206)
	(gr_line (start 2 0) (end 18 0) (layer "Edge.Cuts"))
	(gr_arc (start 18 0) (mid 19.4 0.6) (end 20 2) (layer "Edge.Cuts"))
	(gr_line (start 20 2) (end 20 10) (layer "Edge.Cuts"))
	(gr_line (start 20 10) (end 2 10) (layer "Edge.Cuts"))
	(gr_line (start 2 10) (end 2 0) (layer "Edge.Cuts"))
)"#;

    let parsed_root = parse_kicad_sch(root_sch)?;
    assert_eq!(parsed_root.sheets.len(), 1);
    assert_eq!(parsed_root.sheets[0].file, "sub.kicad_sch");
    assert_eq!(
        parsed_root
            .components
            .get("R1")
            .and_then(|c| c.pin_nets.get("1"))
            .map(String::as_str),
        Some("SYSTEM_3V3")
    );

    let merged = DesignIr::from_kicad_sheets(&[root_sch, sub_sch], pcb)?;
    assert_eq!(merged.project_name, "MultiSheet");
    assert!(merged.components.contains_key("R1"));
    assert!(merged.components.contains_key("R2"));
    assert!(merged.board_outline.len() >= 5);
    Ok(())
}

#[test]
fn library_tables_reject_hardcoded_paths_violating_adr0002() -> TestResult {
    let bad_entries = vec![LibraryTableEntry {
        name: OWO_CUSTOM_LIBRARY_NAME.to_owned(),
        lib_type: "KiCad".to_owned(),
        uri: "/opt/local/OwO-Custom-Parts.kicad_sym".to_owned(),
        options: String::new(),
        description: "Hardcoded absolute path".to_owned(),
    }];
    assert!(matches!(
        emit_sym_lib_table(&bad_entries),
        Err(CadCoreError::InvalidLibraryUri { .. })
    ));
    assert!(matches!(
        emit_fp_lib_table(&bad_entries),
        Err(CadCoreError::InvalidLibraryUri { .. })
    ));
    Ok(())
}

#[test]
fn parses_kicad_exported_sexpr_netlist() -> TestResult {
    let net_doc = r#"(export (version "E")
	(components
		(comp (ref "R1") (value "10k") (footprint "OwO-Custom-Parts:SMD_0603_METRIC_1608")
			(libsource (lib "OwO-Custom-Parts") (part "RESISTOR_0603_10K"))
		)
		(comp (ref "U1") (value "ESP32-S3") (footprint "OwO-Custom-Parts:MCU_QFN_SYNTHETIC")
			(libsource (lib "OwO-Custom-Parts") (part "ESP32_S3_SYNTHETIC_MCU"))
		)
	)
	(nets
		(net (code "1") (name "SYSTEM_3V3")
			(node (ref "R1") (pin "1") (pinfunction "TERMINAL_1") (pintype "passive"))
			(node (ref "U1") (pin "1") (pinfunction "VDD_3V3") (pintype "power_in"))
		)
		(net (code "2") (name "GND")
			(node (ref "R1") (pin "2") (pinfunction "TERMINAL_2") (pintype "passive"))
			(node (ref "U1") (pin "2") (pinfunction "GND") (pintype "power_in"))
		)
	)
)
"#;
    let snapshot = parse_kicad_netlist(net_doc)?;
    assert_eq!(snapshot.components.len(), 2);
    assert_eq!(snapshot.nets.len(), 2);
    assert!(snapshot.nets.contains_key("SYSTEM_3V3"));
    assert!(snapshot.nets.contains_key("GND"));
    let tiny = Sexpr::list(vec![Sexpr::symbol("net"), Sexpr::string("GND")]);
    assert_eq!(format_sexpr(&tiny).trim(), "(net \"GND\")");
    Ok(())
}

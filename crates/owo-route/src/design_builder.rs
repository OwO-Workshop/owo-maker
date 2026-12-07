//! Synthesizes a 7-Rule-clean KiCad 10 `DesignIr` from a validated [`LayoutSpec`] and routed copper.

use std::collections::{BTreeMap, BTreeSet};

use owo_cad_core::ir::{
    ComponentInstance, CopperZone, DesignIr, DrcConfig, FootprintDef, KeepoutZone,
    LibraryTableEntry, NetDef, OWO_CUSTOM_LIBRARY_NAME, PinDirection, SymbolDef, SymbolPinDef,
    TrackSegment, ViaDef,
};
use owo_cad_core::units::PointMm;

use crate::error::RouteResult;
use crate::spec::{
    ComponentSpec, LayoutSpec, PCBWAY_MIN_ANNULAR_RING_MM, PCBWAY_MIN_CLEARANCE_MM,
    PCBWAY_MIN_DRILL_MM, PCBWAY_MIN_EDGE_CLEARANCE_MM, PCBWAY_MIN_TRACK_WIDTH_MM,
};

/// Horizontal spacing in millimeters between synthesized schematic symbols (`30.48 mm` = 1200 mil).
const SCHEMATIC_COL_PITCH_MM: f64 = 30.48;
/// Vertical spacing in millimeters between synthesized schematic rows (`35.56 mm` = 1400 mil).
const SCHEMATIC_ROW_PITCH_MM: f64 = 35.56;
/// Number of schematic symbols placed per row in the generated `.kicad_sch`.
const SCHEMATIC_COLS_PER_ROW: usize = 5;
/// Schematic origin offset in millimeters (`38.1 mm` = 1500 mil).
const SCHEMATIC_ORIGIN_MM: f64 = 38.1;
/// Vertical spacing between pins on a synthesized schematic symbol (`2.54 mm` = 100 mil).
const SCHEMATIC_PIN_PITCH_MM: f64 = 2.54;
/// Standard KiCad schematic pin stem length in millimeters (`2.54 mm` = 100 mil).
const SCHEMATIC_PIN_LENGTH_MM: f64 = 2.54;
/// Horizontal pin tip offset from synthesized schematic symbol origin (`5.08 mm` = 200 mil).
const SCHEMATIC_PIN_OFFSET_X_MM: f64 = 5.08;

/// Infers a clean single-letter reference prefix (`"R"`, `"C"`, `"U"`, `"J"`, etc.) from `refdes`.
fn reference_prefix_for(refdes: &str) -> String {
    let prefix: String = refdes
        .chars()
        .take_while(|ch| ch.is_ascii_alphabetic())
        .collect();
    if prefix.is_empty() {
        "U".to_owned()
    } else {
        prefix
    }
}

/// Builds a synthetic `OwO-Custom-Parts` schematic [`SymbolDef`] matching all pads of `comp`.
fn synthesize_symbol_def(comp: &ComponentSpec, symbol_name: &str) -> SymbolDef {
    let mut pins = BTreeMap::new();
    let pad_count = comp.pads.len();
    let left_count = pad_count.div_ceil(2);

    for (idx, pad) in comp.pads.iter().enumerate() {
        let on_left = idx < left_count;
        let row = if on_left { idx } else { idx - left_count };
        let x = if on_left {
            -SCHEMATIC_PIN_OFFSET_X_MM
        } else {
            SCHEMATIC_PIN_OFFSET_X_MM
        };
        let y = -((row as f64) * SCHEMATIC_PIN_PITCH_MM);
        let angle_deg = if on_left { 0.0 } else { 180.0 };
        pins.insert(
            pad.number.clone(),
            SymbolPinDef {
                number: pad.number.clone(),
                name: format!("P{}", pad.number),
                direction: PinDirection::Passive,
                at: PointMm::new(x, y),
                angle_deg,
                length_mm: SCHEMATIC_PIN_LENGTH_MM,
            },
        );
    }

    SymbolDef {
        library: OWO_CUSTOM_LIBRARY_NAME.to_owned(),
        name: symbol_name.to_owned(),
        reference_prefix: reference_prefix_for(&comp.refdes),
        default_value: comp.value.clone(),
        footprint: format!("{OWO_CUSTOM_LIBRARY_NAME}:{}", comp.footprint_name),
        datasheet: "~".to_owned(),
        description: format!("Routed OwO component {symbol_name}"),
        mpn: comp.mpn.clone(),
        manufacturer: comp.manufacturer.clone(),
        is_power: false,
        in_bom: true,
        on_board: true,
        in_pos_files: true,
        pins,
    }
}

/// Builds a [`FootprintDef`] from `comp`'s pad definitions and courtyard.
fn synthesize_footprint_def(comp: &ComponentSpec) -> FootprintDef {
    let mut pads = BTreeMap::new();
    for pad in &comp.pads {
        pads.insert(pad.number.clone(), pad.to_pad_def());
    }
    FootprintDef {
        library: OWO_CUSTOM_LIBRARY_NAME.to_owned(),
        name: comp.footprint_name.clone(),
        description: format!("OwO routed footprint {}", comp.footprint_name),
        courtyard: Some(comp.courtyard),
        model_3d_path: None,
        pads,
    }
}

/// Computes the board [`DrcConfig`] from `spec`, clamped to PCBWay 4-layer minimums.
fn build_drc_config(spec: &LayoutSpec) -> DrcConfig {
    let mut cfg = DrcConfig {
        min_track_width_mm: PCBWAY_MIN_TRACK_WIDTH_MM,
        min_clearance_mm: PCBWAY_MIN_CLEARANCE_MM,
        min_drill_mm: PCBWAY_MIN_DRILL_MM,
        min_edge_clearance_mm: spec
            .board
            .edge_clearance_mm
            .max(PCBWAY_MIN_EDGE_CLEARANCE_MM),
        min_annular_ring_mm: PCBWAY_MIN_ANNULAR_RING_MM,
        ..DrcConfig::default()
    };
    if let Some(first_dp) = spec.diff_pairs.first() {
        cfg.diff_pair_width_mm = first_dp.width_mm;
        cfg.diff_pair_gap_mm = first_dp.gap_mm;
    }
    cfg
}

/// Builds a complete deterministic KiCad 10 [`DesignIr`] from `spec` and routed copper.
pub fn build_design_ir(
    spec: &LayoutSpec,
    zones: Vec<CopperZone>,
    tracks: Vec<TrackSegment>,
    vias: Vec<ViaDef>,
) -> RouteResult<DesignIr> {
    let mut design = DesignIr::new(&spec.board.project_name);
    design.revision = spec.board.revision.clone();
    design.company = spec.board.company.clone();
    design.board_finish = spec.board.board_finish();
    design.board_outline = spec.board.outline_polygon();
    design.drc_rules = build_drc_config(spec);

    // Local ${KIPRJMOD} library tables matching `write_routed_project` layout (ADR-0002).
    design.sym_lib_table = vec![LibraryTableEntry {
        name: OWO_CUSTOM_LIBRARY_NAME.to_owned(),
        lib_type: "KiCad".to_owned(),
        uri: format!("${{KIPRJMOD}}/{OWO_CUSTOM_LIBRARY_NAME}.kicad_sym"),
        options: String::new(),
        description: "OwO project-owned custom symbol library".to_owned(),
    }];
    design.fp_lib_table = vec![LibraryTableEntry {
        name: OWO_CUSTOM_LIBRARY_NAME.to_owned(),
        lib_type: "KiCad".to_owned(),
        uri: format!("${{KIPRJMOD}}/{OWO_CUSTOM_LIBRARY_NAME}.pretty"),
        options: String::new(),
        description: "OwO project-owned custom footprint library".to_owned(),
    }];

    for net in &spec.nets {
        design.nets.insert(
            net.name.clone(),
            NetDef {
                name: net.name.clone(),
                net_class: Some(net.net_class.clone()),
                is_power: net.is_power || net.name == spec.stackup.ground_net,
            },
        );
    }
    design
        .nets
        .entry(spec.stackup.ground_net.clone())
        .or_insert_with(|| NetDef {
            name: spec.stackup.ground_net.clone(),
            net_class: None,
            is_power: true,
        });

    let mut sorted_components: Vec<&ComponentSpec> = spec.components.iter().collect();
    sorted_components.sort_by(|a, b| a.refdes.cmp(&b.refdes));

    for (idx, comp) in sorted_components.iter().enumerate() {
        let symbol_name = comp
            .symbol_name
            .clone()
            .unwrap_or_else(|| comp.footprint_name.clone());
        let sym_key = format!("{OWO_CUSTOM_LIBRARY_NAME}:{symbol_name}");
        design
            .symbols
            .entry(sym_key)
            .or_insert_with(|| synthesize_symbol_def(comp, &symbol_name));

        let fp_key = format!("{OWO_CUSTOM_LIBRARY_NAME}:{}", comp.footprint_name);
        design
            .footprints
            .entry(fp_key)
            .or_insert_with(|| synthesize_footprint_def(comp));

        let mut pin_nets = BTreeMap::new();
        let mut no_connect_pins = BTreeSet::new();
        for pad in &comp.pads {
            if let Some(net_name) = &pad.net
                && !net_name.trim().is_empty()
            {
                pin_nets.insert(pad.number.clone(), net_name.clone());
            } else {
                no_connect_pins.insert(pad.number.clone());
            }
        }

        let col = idx % SCHEMATIC_COLS_PER_ROW;
        let row = idx / SCHEMATIC_COLS_PER_ROW;
        let sch_position = PointMm::new(
            SCHEMATIC_ORIGIN_MM + (col as f64) * SCHEMATIC_COL_PITCH_MM,
            SCHEMATIC_ORIGIN_MM + (row as f64) * SCHEMATIC_ROW_PITCH_MM,
        );

        design.components.insert(
            comp.refdes.clone(),
            ComponentInstance {
                refdes: comp.refdes.clone(),
                library: OWO_CUSTOM_LIBRARY_NAME.to_owned(),
                symbol_name,
                footprint_library: OWO_CUSTOM_LIBRARY_NAME.to_owned(),
                footprint_name: comp.footprint_name.clone(),
                value: comp.value.clone(),
                mpn: comp.mpn.clone(),
                manufacturer: comp.manufacturer.clone(),
                dnp: false,
                in_bom: true,
                on_board: true,
                sch_position,
                sch_angle_deg: 0.0,
                pcb_position: comp.at,
                pcb_angle_deg: comp.angle_deg,
                pcb_layer: comp.layer,
                pin_nets,
                no_connect_pins,
                properties: BTreeMap::new(),
            },
        );
    }

    for ko in &spec.keepouts {
        if let Some(polygon) = ko.resolved_polygon() {
            design.keepouts.push(KeepoutZone {
                name: ko.name.clone(),
                layers: ko.effective_layers(),
                disallow_tracks: ko.disallow_tracks,
                disallow_vias: ko.disallow_vias,
                disallow_pads: ko.disallow_pads,
                disallow_copperpour: ko.disallow_copperpour,
                disallow_footprints: ko.disallow_footprints,
                polygon,
            });
        }
    }

    design.zones = zones;
    design.tracks = tracks;
    design.vias = vias;
    design.validate()?;
    Ok(design)
}

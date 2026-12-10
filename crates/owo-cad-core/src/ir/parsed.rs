//! Parsed KiCad schematic, board, and netlist snapshot types plus shared S-expression helpers.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::error::{CadCoreError, CadCoreResult};
use crate::sexpr::{Sexpr, parse_sexpr};
use crate::units::{PointMm, RectMm};

use super::{
    BoardFinish, CopperLayer, CopperZone, KeepoutZone, PadDef, PinDirection, PinRef, SymbolDef,
    TrackArc, TrackSegment, ViaDef,
};

/// Hierarchical sub-sheet reference declared inside a `.kicad_sch` document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedSheetRef {
    /// Human-readable sheet name (`Sheetname` property).
    pub name: String,
    /// Relative schematic filename (`Sheetfile` property).
    pub file: String,
    /// Hierarchical sheet UUID.
    pub uuid: String,
}

/// Parsed component metadata extracted from a `.kicad_sch` file.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ParsedComponent {
    /// Reference designator.
    pub refdes: String,
    /// Full `Lib:Symbol` identifier.
    pub lib_id: String,
    /// Library nickname parsed from `lib_id`.
    pub library: String,
    /// Symbol name parsed from `lib_id`.
    pub symbol_name: String,
    /// Component value.
    pub value: String,
    /// Footprint reference (`Lib:Footprint`).
    pub footprint: String,
    /// Optional MPN property.
    pub mpn: Option<String>,
    /// Optional manufacturer property.
    pub manufacturer: Option<String>,
    /// Symbol instance UUID.
    pub uuid: String,
    /// Instance sheet path (`/<root_uuid>/<inst_uuid>`).
    pub instance_path: String,
    /// Schematic coordinate in millimeters.
    pub at: PointMm,
    /// Rotation in degrees.
    pub angle_deg: f64,
    /// Do-Not-Populate flag.
    pub dnp: bool,
    /// Included in BOM flag.
    pub in_bom: bool,
    /// Present on PCB flag.
    pub on_board: bool,
    /// Pin number -> net name resolved from schematic wires and labels.
    pub pin_nets: BTreeMap<String, String>,
    /// Explicitly marked no-connect pins.
    pub no_connect_pins: BTreeSet<String>,
    /// Additional non-standard component properties.
    pub properties: BTreeMap<String, String>,
}

/// Parsed representation of a KiCad 10 `.kicad_sch` document.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ParsedSchematic {
    /// Schematic format version integer (expected `20250114`).
    pub version: u32,
    /// Root sheet UUID.
    pub uuid: String,
    /// Optional project name extracted from `(instances (project ...))`.
    pub project_name: Option<String>,
    /// Optional title extracted from `(title_block (title ...))`.
    pub title: Option<String>,
    /// Embedded symbol definitions keyed by `lib_id`.
    pub lib_symbols: BTreeMap<String, SymbolDef>,
    /// Hierarchical sub-sheets declared on this sheet.
    pub sheets: Vec<ParsedSheetRef>,
    /// Placed non-power component instances keyed by reference designator.
    pub components: BTreeMap<String, ParsedComponent>,
    /// Resolved net name -> connected pins.
    pub nets: BTreeMap<String, BTreeSet<PinRef>>,
    /// No-connect marker coordinates in millimeters.
    pub no_connects: Vec<PointMm>,
}

/// Parsed footprint placement extracted from a `.kicad_pcb` file.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ParsedFootprint {
    /// Reference designator.
    pub refdes: String,
    /// Full `Lib:Footprint` identifier.
    pub lib_id: String,
    /// Library nickname parsed from `lib_id`.
    pub library: String,
    /// Footprint name parsed from `lib_id`.
    pub footprint_name: String,
    /// Footprint value property.
    pub value: String,
    /// Footprint UUID.
    pub uuid: String,
    /// Schematic link path (`/<root_uuid>/<inst_uuid>`), if present.
    pub path: Option<String>,
    /// Mounting copper layer.
    pub layer: CopperLayer,
    /// Board coordinate in millimeters.
    pub at: PointMm,
    /// Rotation in degrees.
    pub angle_deg: f64,
    /// Pad number -> net name.
    pub pad_nets: BTreeMap<String, String>,
    /// Parsed pad geometry definitions preserved for round-trip linting and re-emission.
    pub pads: Vec<PadDef>,
    /// Optional courtyard bounding box derived from `F.CrtYd` / `B.CrtYd` graphics.
    pub courtyard: Option<RectMm>,
    /// Optional 3D model path attached to this footprint.
    pub model_3d_path: Option<String>,
}

/// Parsed representation of a KiCad 10 `.kicad_pcb` document.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ParsedBoard {
    /// PCB format version integer (expected `20260206`).
    pub version: u32,
    /// Stackup and finish metadata.
    pub board_finish: BoardFinish,
    /// Placed footprints keyed by reference designator.
    pub footprints: BTreeMap<String, ParsedFootprint>,
    /// All net names discovered in the board.
    pub nets: BTreeSet<String>,
    /// Copper track segments.
    pub tracks: Vec<TrackSegment>,
    /// Smooth copper arc segments.
    pub arcs: Vec<TrackArc>,
    /// Copper vias.
    pub vias: Vec<ViaDef>,
    /// Copper pour zones.
    pub zones: Vec<CopperZone>,
    /// Rule-area keepout zones.
    pub keepouts: Vec<KeepoutZone>,
    /// Edge-cuts line segments.
    pub edge_cuts: Vec<(PointMm, PointMm)>,
    /// Edge-cuts corner arcs `(start, mid, end)`.
    pub edge_cut_arcs: Vec<(PointMm, PointMm, PointMm)>,
}

/// Component metadata stored inside a `NetlistSnapshot`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NetlistComponent {
    /// Reference designator.
    pub refdes: String,
    /// Symbol library nickname.
    pub library: String,
    /// Symbol / deviceset name.
    pub symbol_name: String,
    /// Footprint library nickname.
    pub footprint_library: String,
    /// Footprint name.
    pub footprint_name: String,
    /// Component value.
    pub value: String,
    /// Manufacturer part number, if any.
    pub mpn: Option<String>,
    /// Do-Not-Populate flag.
    pub dnp: bool,
    /// Included in BOM flag.
    pub in_bom: bool,
    /// Pin number -> electrical direction (if known from symbol definition).
    pub pin_directions: BTreeMap<String, PinDirection>,
    /// Pin number -> verbose pin name (if known from symbol definition).
    pub pin_names: BTreeMap<String, String>,
    /// Explicitly marked no-connect pins (pin numbers or names).
    pub no_connect_pins: BTreeSet<String>,
}

/// Normalized electrical netlist snapshot evaluated by `connectivity-tests.toml`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NetlistSnapshot {
    /// Board or project name.
    pub project_name: String,
    /// Components keyed by reference designator.
    pub components: BTreeMap<String, NetlistComponent>,
    /// Net name -> ordered set of connected pins.
    pub nets: BTreeMap<String, BTreeSet<PinRef>>,
    /// Reverse lookup `(refdes, pin)` -> net name.
    pub pin_to_net: BTreeMap<PinRef, String>,
}

/// Splits a KiCad `"Library:Item"` identifier into `(library, item)`.
pub(crate) fn split_lib_id(lib_id: &str) -> (String, String) {
    if let Some((lib, item)) = lib_id.split_once(':') {
        (lib.to_owned(), item.to_owned())
    } else {
        (String::new(), lib_id.to_owned())
    }
}

/// Transforms a local symbol pin coordinate into KiCad schematic sheet space with rotation and mirror.
pub(crate) fn transform_schematic_pin_mirrored(
    sym_origin: PointMm,
    sym_angle_deg: f64,
    mirror: Option<&str>,
    pin_local: PointMm,
) -> PointMm {
    let (mx, my) = match mirror {
        Some("x") => (pin_local.x, -pin_local.y),
        Some("y") => (-pin_local.x, pin_local.y),
        _ => (pin_local.x, pin_local.y),
    };
    let rad = sym_angle_deg.to_radians();
    let cos = rad.cos();
    let sin = rad.sin();
    let rx = mx * cos - my * sin;
    let ry = mx * sin + my * cos;
    // KiCad symbol local Y increases upward while schematic sheet Y increases downward.
    PointMm::new(sym_origin.x + rx, sym_origin.y - ry)
}

/// Transforms an unmirrored local symbol pin coordinate into KiCad schematic sheet space.
pub(crate) fn transform_schematic_pin(
    sym_origin: PointMm,
    sym_angle_deg: f64,
    pin_local: PointMm,
) -> PointMm {
    transform_schematic_pin_mirrored(sym_origin, sym_angle_deg, None, pin_local)
}

/// Parses a KiCad document root and validates its expected root tag and numeric `(version ...)` header.
pub(super) fn parse_kicad_root(input: &str, expected_tag: &str) -> CadCoreResult<(Sexpr, u32)> {
    let root = parse_sexpr(input)?;
    if root.head() != Some(expected_tag) {
        return Err(CadCoreError::KicadFormat {
            kind: expected_tag.to_owned(),
            message: format!(
                "expected '({expected_tag} ...)' root, got {:?}",
                root.head()
            ),
        });
    }
    let version = root
        .child_str("version")
        .and_then(|v| v.parse::<u32>().ok())
        .ok_or_else(|| CadCoreError::KicadFormat {
            kind: expected_tag.to_owned(),
            message: "missing or invalid (version ...) header".to_owned(),
        })?;
    Ok((root, version))
}

/// Extracts `(x, y, angle)` from a KiCad `(at x y [angle])` child form.
pub(super) fn parse_at_xyz(node: &Sexpr) -> Option<(PointMm, f64)> {
    let at = node.find_child("at")?;
    let x = at.items().get(1)?.as_f64()?;
    let y = at.items().get(2)?.as_f64()?;
    let angle = at.items().get(3).and_then(Sexpr::as_f64).unwrap_or(0.0);
    Some((PointMm::new(x, y), angle))
}

/// Extracts `(x, y)` from a KiCad `(tag x y)` child form.
pub(super) fn parse_xy_child(node: &Sexpr, tag: &str) -> Option<PointMm> {
    let child = node.find_child(tag)?;
    let x = child.items().get(1)?.as_f64()?;
    let y = child.items().get(2)?.as_f64()?;
    Some(PointMm::new(x, y))
}

/// Extracts a `(property "<name>" "<value>" ...)` value from a symbol or footprint node.
pub(super) fn find_property(node: &Sexpr, prop_name: &str) -> Option<String> {
    for prop in node.find_children("property") {
        let key = prop.items().get(1).and_then(Sexpr::as_str);
        let val = prop.items().get(2).and_then(Sexpr::as_str);
        if key == Some(prop_name) {
            return val.map(str::to_owned);
        }
    }
    None
}

/// Collects all non-standard `(property "<key>" "<value>")` entries on a schematic symbol instance.
pub(super) fn collect_custom_properties(node: &Sexpr) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for prop in node.find_children("property") {
        let (Some(key), Some(val)) = (
            prop.items().get(1).and_then(Sexpr::as_str),
            prop.items().get(2).and_then(Sexpr::as_str),
        ) else {
            continue;
        };
        if matches!(
            key,
            "Reference"
                | "Value"
                | "Footprint"
                | "Datasheet"
                | "Description"
                | "MPN"
                | "MANUFACTURER"
        ) {
            continue;
        }
        out.insert(key.to_owned(), val.to_owned());
    }
    out
}

/// Parses KiCad boolean atom (`yes` / `no`).
pub(super) fn parse_kicad_bool(node: &Sexpr, tag: &str, default: bool) -> bool {
    match node.child_str(tag) {
        Some("yes") => true,
        Some("no") => false,
        _ => default,
    }
}

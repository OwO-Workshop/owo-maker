//! Shared deterministic KiCad 10 ECAD intermediate representation (`DesignIr`) and round-trip parsers.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::error::{CadCoreError, CadCoreResult};
use crate::units::{PointMm, RectMm};
use crate::uuid5::{owo_kicad_uuid, sheet_instance_path};

mod parsed;
mod parsers;

pub use parsed::{
    NetlistComponent, NetlistSnapshot, ParsedBoard, ParsedComponent, ParsedFootprint,
    ParsedSchematic, ParsedSheetRef,
};
pub(crate) use parsed::{split_lib_id, transform_schematic_pin, transform_schematic_pin_mirrored};
pub use parsers::{parse_kicad_netlist, parse_kicad_pcb, parse_kicad_sch, parse_lib_table};

/// Required OwO project-owned KiCad library name (`AGENTS.md` Rule 6).
pub const OWO_CUSTOM_LIBRARY_NAME: &str = "OwO-Custom-Parts";

/// KiCad 10 schematic format version header (`20250114`).
pub const KICAD_SCH_VERSION: u32 = 20250114;

/// KiCad 10 PCB format version header (`20260206`).
pub const KICAD_PCB_VERSION: u32 = 20260206;

/// KiCad 10 symbol library format version header (`20251024`).
pub const KICAD_SYM_VERSION: u32 = 20251024;

/// KiCad 10 footprint (`.kicad_mod`) format version header (`20260206`).
pub const KICAD_MOD_VERSION: u32 = 20260206;

/// Four-layer PCB copper layer identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum CopperLayer {
    /// Layer 1 top copper (`F.Cu`).
    FrontCu,
    /// Layer 2 inner ground reference plane (`In1.Cu`).
    Inner1Cu,
    /// Layer 3 inner power/ground plane (`In2.Cu`).
    Inner2Cu,
    /// Layer 4 bottom copper (`B.Cu`).
    BackCu,
}

impl CopperLayer {
    /// Returns the canonical KiCad layer name string.
    #[must_use]
    pub const fn as_kicad_name(self) -> &'static str {
        match self {
            Self::FrontCu => "F.Cu",
            Self::Inner1Cu => "In1.Cu",
            Self::Inner2Cu => "In2.Cu",
            Self::BackCu => "B.Cu",
        }
    }

    /// Parses a KiCad copper layer name into a `CopperLayer`.
    #[must_use]
    pub fn from_kicad_name(name: &str) -> Option<Self> {
        match name {
            "F.Cu" => Some(Self::FrontCu),
            "In1.Cu" => Some(Self::Inner1Cu),
            "In2.Cu" => Some(Self::Inner2Cu),
            "B.Cu" => Some(Self::BackCu),
            _ => None,
        }
    }

    /// Returns all four standard copper layers in stackup order.
    #[must_use]
    pub const fn all_four() -> [Self; 4] {
        [Self::FrontCu, Self::Inner1Cu, Self::Inner2Cu, Self::BackCu]
    }

    /// Returns the 0-based vertical stackup index (`0 = F.Cu` .. `3 = B.Cu`).
    #[must_use]
    pub const fn stackup_index(self) -> u8 {
        match self {
            Self::FrontCu => 0,
            Self::Inner1Cu => 1,
            Self::Inner2Cu => 2,
            Self::BackCu => 3,
        }
    }
}

/// Electrical pin direction matching KiCad 10 symbol pin types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PinDirection {
    /// Signal input.
    Input,
    /// Signal output.
    Output,
    /// Bidirectional signal.
    Bidirectional,
    /// Tri-state output.
    TriState,
    /// Passive two-terminal or generic pin.
    Passive,
    /// Free pin.
    Free,
    /// Unspecified pin.
    Unspecified,
    /// Power input pin.
    PowerIn,
    /// Power output pin.
    PowerOut,
    /// Open-collector output pin.
    OpenCollector,
    /// Open-emitter output pin.
    OpenEmitter,
    /// Explicit no-connect pin.
    NoConnect,
}

impl PinDirection {
    /// Returns the KiCad 10 S-expression keyword for this pin direction.
    #[must_use]
    pub const fn as_kicad_keyword(self) -> &'static str {
        match self {
            Self::Input => "input",
            Self::Output => "output",
            Self::Bidirectional => "bidirectional",
            Self::TriState => "tri_state",
            Self::Passive => "passive",
            Self::Free => "free",
            Self::Unspecified => "unspecified",
            Self::PowerIn => "power_in",
            Self::PowerOut => "power_out",
            Self::OpenCollector => "open_collector",
            Self::OpenEmitter => "open_emitter",
            Self::NoConnect => "no_connect",
        }
    }

    /// Parses a KiCad 10 pin direction keyword.
    #[must_use]
    pub fn from_kicad_keyword(keyword: &str) -> Option<Self> {
        match keyword {
            "input" => Some(Self::Input),
            "output" => Some(Self::Output),
            "bidirectional" => Some(Self::Bidirectional),
            "tri_state" => Some(Self::TriState),
            "passive" => Some(Self::Passive),
            "free" => Some(Self::Free),
            "unspecified" => Some(Self::Unspecified),
            "power_in" => Some(Self::PowerIn),
            "power_out" => Some(Self::PowerOut),
            "open_collector" => Some(Self::OpenCollector),
            "open_emitter" => Some(Self::OpenEmitter),
            "no_connect" => Some(Self::NoConnect),
            _ => None,
        }
    }
}

/// Pin definition inside a schematic symbol.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SymbolPinDef {
    /// Pin number string (for example `"1"`, `"A5"`, `"EP"`).
    pub number: String,
    /// Verbose pin signal name (for example `"GPIO12"`, `"VDD_3V3"`).
    pub name: String,
    /// Electrical pin direction.
    pub direction: PinDirection,
    /// Pin tip position relative to the symbol origin in millimeters.
    pub at: PointMm,
    /// Pin orientation angle in degrees (`0`, `90`, `180`, `270`).
    pub angle_deg: f64,
    /// Pin stem length in millimeters.
    pub length_mm: f64,
}

/// Schematic symbol definition stored in `.kicad_sym` and embedded in `.kicad_sch`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SymbolDef {
    /// Owning symbol library name (must be `OwO-Custom-Parts` for OwO boards).
    pub library: String,
    /// Symbol name within the library.
    pub name: String,
    /// Reference designator prefix (for example `"R"`, `"C"`, `"U"`, `"J"`).
    pub reference_prefix: String,
    /// Default value string.
    pub default_value: String,
    /// Default `Lib:Footprint` reference.
    pub footprint: String,
    /// Datasheet path or identifier.
    pub datasheet: String,
    /// Human-readable symbol description.
    pub description: String,
    /// Manufacturer part number, if applicable.
    pub mpn: Option<String>,
    /// Manufacturer name, if applicable.
    pub manufacturer: Option<String>,
    /// True for power rail symbols (such as `GND`, `SYSTEM_3V3`).
    pub is_power: bool,
    /// Whether the symbol is included in BOM exports.
    pub in_bom: bool,
    /// Whether the symbol maps to a physical PCB footprint.
    pub on_board: bool,
    /// Whether the symbol is included in pick-and-place exports.
    pub in_pos_files: bool,
    /// Deterministic map of pin number to symbol pin definition.
    pub pins: BTreeMap<String, SymbolPinDef>,
}

/// Footprint pad technology type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PadKind {
    /// Surface-mount pad (`smd`).
    Smd,
    /// Plated through-hole pad (`thru_hole`).
    ThruHole,
    /// Non-plated through-hole (`np_thru_hole`).
    NpThruHole,
}

impl PadKind {
    /// Returns the KiCad 10 pad type keyword.
    #[must_use]
    pub const fn as_kicad_keyword(self) -> &'static str {
        match self {
            Self::Smd => "smd",
            Self::ThruHole => "thru_hole",
            Self::NpThruHole => "np_thru_hole",
        }
    }

    /// Parses a KiCad 10 pad type keyword.
    #[must_use]
    pub fn from_kicad_keyword(keyword: &str) -> Option<Self> {
        match keyword {
            "smd" => Some(Self::Smd),
            "thru_hole" => Some(Self::ThruHole),
            "np_thru_hole" => Some(Self::NpThruHole),
            _ => None,
        }
    }
}

/// Footprint pad shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PadShape {
    /// Sharp rectangle (`rect`).
    Rect,
    /// Rounded rectangle (`roundrect`).
    RoundRect,
    /// Circular pad (`circle`).
    Circle,
    /// Oval/obround pad (`oval`).
    Oval,
}

impl PadShape {
    /// Returns the KiCad 10 pad shape keyword.
    #[must_use]
    pub const fn as_kicad_keyword(self) -> &'static str {
        match self {
            Self::Rect => "rect",
            Self::RoundRect => "roundrect",
            Self::Circle => "circle",
            Self::Oval => "oval",
        }
    }

    /// Parses a KiCad 10 pad shape keyword.
    #[must_use]
    pub fn from_kicad_keyword(keyword: &str) -> Option<Self> {
        match keyword {
            "rect" => Some(Self::Rect),
            "roundrect" => Some(Self::RoundRect),
            "circle" => Some(Self::Circle),
            "oval" => Some(Self::Oval),
            _ => None,
        }
    }
}

/// Footprint pad definition.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PadDef {
    /// Pad number matching the corresponding schematic symbol pin number.
    pub number: String,
    /// Pad technology type.
    pub kind: PadKind,
    /// Pad geometry shape.
    pub shape: PadShape,
    /// Pad center relative to footprint origin in millimeters.
    pub at: PointMm,
    /// Pad rotation in degrees.
    pub angle_deg: f64,
    /// Pad width in millimeters.
    pub size_x_mm: f64,
    /// Pad height in millimeters.
    pub size_y_mm: f64,
    /// Optional drill diameter in millimeters for through-hole pads.
    pub drill_mm: Option<f64>,
    /// KiCad layer names occupied by the pad.
    pub layers: Vec<String>,
}

/// Footprint definition stored in `.kicad_mod` and instantiated in `.kicad_pcb`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FootprintDef {
    /// Owning footprint library name.
    pub library: String,
    /// Footprint name within the library.
    pub name: String,
    /// Human-readable footprint description.
    pub description: String,
    /// Optional courtyard bounding rectangle relative to the footprint origin.
    pub courtyard: Option<RectMm>,
    /// Optional `${KIPRJMOD}`-relative 3D STEP model path.
    pub model_3d_path: Option<String>,
    /// Deterministic map of pad number to pad definition.
    pub pads: BTreeMap<String, PadDef>,
}

/// Entry inside a KiCad `sym-lib-table` or `fp-lib-table`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LibraryTableEntry {
    /// Library nickname (for example `OwO-Custom-Parts`).
    pub name: String,
    /// KiCad library plugin type (typically `"KiCad"`).
    pub lib_type: String,
    /// Library URI (must use `${KIPRJMOD}` relative paths per `ADR-0002`).
    pub uri: String,
    /// Optional KiCad plugin options string.
    pub options: String,
    /// Human-readable library description.
    pub description: String,
}

/// Board stackup and fabrication finish metadata (`ADR-0011` Black & Gold).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BoardFinish {
    /// Solder mask color (must be `"Black"` for OwO Black & Gold).
    pub solder_mask_color: String,
    /// Silkscreen ink color (must be `"White"` for OwO Black & Gold).
    pub silkscreen_color: String,
    /// Surface finish (must be `"ENIG"` for OwO Black & Gold).
    pub copper_finish: String,
    /// Finished board thickness in millimeters (`1.6`).
    pub thickness_mm: f64,
    /// Copper layer count (`4` for OwO 4-layer stackup).
    pub layer_count: u8,
}

impl BoardFinish {
    /// Returns the locked OwO 4-layer Black & Gold PCB finish (`ADR-0011`).
    #[must_use]
    pub fn owo_black_and_gold() -> Self {
        Self {
            solder_mask_color: "Black".to_owned(),
            silkscreen_color: "White".to_owned(),
            copper_finish: "ENIG".to_owned(),
            thickness_mm: 1.6,
            layer_count: 4,
        }
    }
}

impl Default for BoardFinish {
    fn default() -> Self {
        Self::owo_black_and_gold()
    }
}

/// PCBWay 4-layer DRC rule parameters emitted into `.kicad_dru` and `.kicad_pro`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DrcConfig {
    /// Minimum copper track width in millimeters (`0.10`).
    pub min_track_width_mm: f64,
    /// Minimum copper-to-copper clearance in millimeters (`0.10`).
    pub min_clearance_mm: f64,
    /// Minimum drill hole diameter in millimeters (`0.30`).
    pub min_drill_mm: f64,
    /// Minimum copper-to-board-edge clearance in millimeters (`0.30`).
    pub min_edge_clearance_mm: f64,
    /// Minimum matte-black solder mask dam width in millimeters (`0.127`).
    pub min_solder_mask_dam_mm: f64,
    /// Minimum annular ring width in millimeters (`0.10`).
    pub min_annular_ring_mm: f64,
    /// Target USB 2.0 `90 Ohm` differential pair track width in millimeters (`0.24`).
    pub diff_pair_width_mm: f64,
    /// Target USB 2.0 `90 Ohm` differential pair gap in millimeters (`0.15`).
    pub diff_pair_gap_mm: f64,
}

impl Default for DrcConfig {
    fn default() -> Self {
        Self {
            min_track_width_mm: 0.10,
            min_clearance_mm: 0.10,
            min_drill_mm: 0.30,
            min_edge_clearance_mm: 0.30,
            min_solder_mask_dam_mm: 0.127,
            min_annular_ring_mm: 0.10,
            diff_pair_width_mm: 0.24,
            diff_pair_gap_mm: 0.15,
        }
    }
}

/// Reference to a specific pin on a component instance.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PinRef {
    /// Component reference designator (for example `"U1"`, `"R12"`).
    pub refdes: String,
    /// Pin number or pin name on that component.
    pub pin: String,
}

impl PinRef {
    /// Creates a new `PinRef`.
    #[must_use]
    pub fn new(refdes: impl Into<String>, pin: impl Into<String>) -> Self {
        Self {
            refdes: refdes.into(),
            pin: pin.into(),
        }
    }
}

/// Placed component shared 1:1 between schematic and PCB.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ComponentInstance {
    /// Reference designator (for example `"U1"`, `"C4"`, `"R10"`).
    pub refdes: String,
    /// Symbol library nickname.
    pub library: String,
    /// Symbol / deviceset name within `library`.
    pub symbol_name: String,
    /// Footprint library nickname.
    pub footprint_library: String,
    /// Footprint name within `footprint_library`.
    pub footprint_name: String,
    /// Component display value (for example `"10k"`, `"100nF"`, `"ESP32-S3-WROOM-1-N16R8"`).
    pub value: String,
    /// Manufacturer part number, if populated.
    pub mpn: Option<String>,
    /// Manufacturer name, if populated.
    pub manufacturer: Option<String>,
    /// Do-Not-Populate flag.
    pub dnp: bool,
    /// Include in BOM flag.
    pub in_bom: bool,
    /// Include on PCB flag.
    pub on_board: bool,
    /// Schematic placement coordinate in millimeters.
    pub sch_position: PointMm,
    /// Schematic symbol rotation in degrees.
    pub sch_angle_deg: f64,
    /// PCB placement coordinate in millimeters.
    pub pcb_position: PointMm,
    /// PCB footprint rotation in degrees.
    pub pcb_angle_deg: f64,
    /// Copper layer on which the footprint is mounted (`FrontCu` or `BackCu`).
    pub pcb_layer: CopperLayer,
    /// Deterministic map of pin number/name to connected net name.
    pub pin_nets: BTreeMap<String, String>,
    /// Set of pins explicitly marked with KiCad no-connect markers.
    pub no_connect_pins: BTreeSet<String>,
    /// Additional custom symbol/footprint properties.
    pub properties: BTreeMap<String, String>,
}

/// Electrical net definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetDef {
    /// Verbose plain-English net name (`RULE-029`).
    pub name: String,
    /// Optional KiCad net class name (for example `"USB2_90OHM_DIFF"`).
    pub net_class: Option<String>,
    /// True if this net is a power or ground rail.
    pub is_power: bool,
}

/// Straight copper track segment on a PCB layer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TrackSegment {
    /// Segment start coordinate in millimeters.
    pub start: PointMm,
    /// Segment end coordinate in millimeters.
    pub end: PointMm,
    /// Copper trace width in millimeters.
    pub width_mm: f64,
    /// Copper layer carrying this segment.
    pub layer: CopperLayer,
    /// Net name carried by this segment.
    pub net: String,
}

/// Smooth copper arc trace segment on a PCB layer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TrackArc {
    /// Arc start coordinate in millimeters.
    pub start: PointMm,
    /// Arc midpoint coordinate in millimeters.
    pub mid: PointMm,
    /// Arc end coordinate in millimeters.
    pub end: PointMm,
    /// Copper trace width in millimeters.
    pub width_mm: f64,
    /// Copper layer carrying this arc.
    pub layer: CopperLayer,
    /// Net name carried by this arc.
    pub net: String,
}

/// Plated copper via connecting two copper layers.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ViaDef {
    /// Via center coordinate in millimeters.
    pub at: PointMm,
    /// Annular pad outer diameter in millimeters.
    pub size_mm: f64,
    /// Drill hole diameter in millimeters.
    pub drill_mm: f64,
    /// Start and end copper layers spanned by this via.
    pub layers: (CopperLayer, CopperLayer),
    /// Net name carried by this via.
    pub net: String,
}

/// Copper pour zone (such as `In1.Cu` solid `GND` plane or `In2.Cu` power zone).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CopperZone {
    /// Optional zone identifier.
    pub name: Option<String>,
    /// Net name assigned to this copper pour.
    pub net: String,
    /// Copper layer containing this pour.
    pub layer: CopperLayer,
    /// Fill priority (higher values fill first).
    pub priority: u32,
    /// Minimum clearance to other nets in millimeters.
    pub clearance_mm: f64,
    /// Minimum copper pour width in millimeters.
    pub min_thickness_mm: f64,
    /// Outer zone outline polygon vertices in millimeters.
    pub polygon: Vec<PointMm>,
    /// Optional filled copper polygons (after zone fill).
    pub filled_polygons: Vec<Vec<PointMm>>,
}

/// Rule-area keepout zone (such as the `-X 9.5 x 23.0 mm` ESP32-S3 RF keepout).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KeepoutZone {
    /// Keepout zone name (referenced by `.kicad_dru`).
    pub name: String,
    /// Set of copper layers restricted by this keepout.
    pub layers: BTreeSet<CopperLayer>,
    /// Whether tracks are disallowed inside the keepout.
    pub disallow_tracks: bool,
    /// Whether vias are disallowed inside the keepout.
    pub disallow_vias: bool,
    /// Whether copper pads are disallowed inside the keepout.
    pub disallow_pads: bool,
    /// Whether copper pours are disallowed inside the keepout.
    pub disallow_copperpour: bool,
    /// Whether footprints are disallowed inside the keepout.
    pub disallow_footprints: bool,
    /// Keepout boundary polygon vertices in millimeters.
    pub polygon: Vec<PointMm>,
}

/// Shared deterministic ECAD intermediate representation driving both `.kicad_sch` and `.kicad_pcb`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DesignIr {
    /// Project name (used in filenames and KiCad instance paths).
    pub project_name: String,
    /// Hardware revision string.
    pub revision: String,
    /// Organization / license string for title blocks.
    pub company: String,
    /// Deterministic root schematic sheet UUIDv5.
    pub root_sheet_uuid: String,
    /// Locked board finish and stackup specification.
    pub board_finish: BoardFinish,
    /// Closed board edge-cuts outline vertices in millimeters.
    pub board_outline: Vec<PointMm>,
    /// DRC rule parameters for `.kicad_dru` and `.kicad_pro`.
    pub drc_rules: DrcConfig,
    /// Symbol library definitions keyed by `"<library>:<name>"` or `"<name>"`.
    pub symbols: BTreeMap<String, SymbolDef>,
    /// Footprint library definitions keyed by `"<library>:<name>"` or `"<name>"`.
    pub footprints: BTreeMap<String, FootprintDef>,
    /// Project-local `sym-lib-table` entries.
    pub sym_lib_table: Vec<LibraryTableEntry>,
    /// Project-local `fp-lib-table` entries.
    pub fp_lib_table: Vec<LibraryTableEntry>,
    /// Placed components keyed deterministically by reference designator.
    pub components: BTreeMap<String, ComponentInstance>,
    /// Electrical net definitions keyed deterministically by net name.
    pub nets: BTreeMap<String, NetDef>,
    /// Copper track segments.
    pub tracks: Vec<TrackSegment>,
    /// Smooth copper arc traces.
    pub arcs: Vec<TrackArc>,
    /// Copper vias.
    pub vias: Vec<ViaDef>,
    /// Copper pour zones.
    pub zones: Vec<CopperZone>,
    /// Rule-area keepout zones.
    pub keepouts: Vec<KeepoutZone>,
}

impl DesignIr {
    /// Creates an empty `DesignIr` with deterministic UUIDv5 root sheet and OwO defaults.
    #[must_use]
    pub fn new(project_name: impl Into<String>) -> Self {
        let project_name = project_name.into();
        let root_sheet_uuid = owo_kicad_uuid(&format!("{project_name}:root_sheet"));
        Self {
            project_name,
            revision: "V1".to_owned(),
            company: "OwO Workshop (CERN-OHL-P-2.0)".to_owned(),
            root_sheet_uuid,
            board_finish: BoardFinish::owo_black_and_gold(),
            board_outline: Vec::new(),
            drc_rules: DrcConfig::default(),
            symbols: BTreeMap::new(),
            footprints: BTreeMap::new(),
            sym_lib_table: vec![LibraryTableEntry {
                name: OWO_CUSTOM_LIBRARY_NAME.to_owned(),
                lib_type: "KiCad".to_owned(),
                uri: "${KIPRJMOD}/../libraries/OwO-Custom-Parts.kicad_sym".to_owned(),
                options: String::new(),
                description: "OwO project-owned custom symbol library".to_owned(),
            }],
            fp_lib_table: vec![LibraryTableEntry {
                name: OWO_CUSTOM_LIBRARY_NAME.to_owned(),
                lib_type: "KiCad".to_owned(),
                uri: "${KIPRJMOD}/../libraries/OwO-Custom-Parts.pretty".to_owned(),
                options: String::new(),
                description: "OwO project-owned custom footprint library".to_owned(),
            }],
            components: BTreeMap::new(),
            nets: BTreeMap::new(),
            tracks: Vec::new(),
            arcs: Vec::new(),
            vias: Vec::new(),
            zones: Vec::new(),
            keepouts: Vec::new(),
        }
    }

    /// Computes the deterministic UUIDv5 for a placed component instance.
    #[must_use]
    pub fn component_uuid(&self, refdes: &str) -> String {
        owo_kicad_uuid(&format!("{}:component:{refdes}", self.project_name))
    }

    /// Computes the KiCad 10 schematic/PCB instance path (`/<root_uuid>/<inst_uuid>`) for `refdes`.
    #[must_use]
    pub fn component_instance_path(&self, refdes: &str) -> String {
        let inst_uuid = self.component_uuid(refdes);
        sheet_instance_path(&self.root_sheet_uuid, &inst_uuid)
    }

    /// Looks up the symbol definition for a component by `"<library>:<symbol_name>"` or `"<symbol_name>"`.
    #[must_use]
    pub fn symbol_for(&self, comp: &ComponentInstance) -> Option<&SymbolDef> {
        let qualified = format!("{}:{}", comp.library, comp.symbol_name);
        self.symbols
            .get(&qualified)
            .or_else(|| self.symbols.get(&comp.symbol_name))
    }

    /// Looks up the footprint definition for a component by `"<fp_lib>:<fp_name>"` or `"<fp_name>"`.
    #[must_use]
    pub fn footprint_for(&self, comp: &ComponentInstance) -> Option<&FootprintDef> {
        let qualified = format!("{}:{}", comp.footprint_library, comp.footprint_name);
        self.footprints
            .get(&qualified)
            .or_else(|| self.footprints.get(&comp.footprint_name))
    }

    /// Validates internal structural invariants of the `DesignIr`.
    pub fn validate(&self) -> CadCoreResult<()> {
        if self.project_name.trim().is_empty() {
            return Err(CadCoreError::InvalidDesignIr {
                message: "project_name must not be empty".to_owned(),
            });
        }
        if self.root_sheet_uuid.trim().is_empty() {
            return Err(CadCoreError::InvalidDesignIr {
                message: "root_sheet_uuid must not be empty".to_owned(),
            });
        }
        for (key, comp) in &self.components {
            if key != &comp.refdes {
                return Err(CadCoreError::InvalidDesignIr {
                    message: format!(
                        "component map key '{key}' does not match refdes '{}'",
                        comp.refdes
                    ),
                });
            }
            if comp.refdes.trim().is_empty() {
                return Err(CadCoreError::InvalidDesignIr {
                    message: "component refdes must not be empty".to_owned(),
                });
            }
        }
        Ok(())
    }

    /// Builds a normalized `NetlistSnapshot` from this `DesignIr`.
    pub fn to_netlist_snapshot(&self) -> CadCoreResult<NetlistSnapshot> {
        self.validate()?;
        let mut components = BTreeMap::new();
        let mut nets: BTreeMap<String, BTreeSet<PinRef>> = BTreeMap::new();
        let mut pin_to_net: BTreeMap<PinRef, String> = BTreeMap::new();

        for net_name in self.nets.keys() {
            nets.entry(net_name.clone()).or_default();
        }

        for (refdes, comp) in &self.components {
            let mut pin_directions = BTreeMap::new();
            let mut pin_names = BTreeMap::new();
            if let Some(sym) = self.symbol_for(comp) {
                for (pin_num, pin_def) in &sym.pins {
                    pin_directions.insert(pin_num.clone(), pin_def.direction);
                    pin_names.insert(pin_num.clone(), pin_def.name.clone());
                }
            }

            for (pin, net_name) in &comp.pin_nets {
                let pin_ref = PinRef::new(refdes.clone(), pin.clone());
                pin_to_net.insert(pin_ref.clone(), net_name.clone());
                nets.entry(net_name.clone()).or_default().insert(pin_ref);
            }

            components.insert(
                refdes.clone(),
                NetlistComponent {
                    refdes: refdes.clone(),
                    library: comp.library.clone(),
                    symbol_name: comp.symbol_name.clone(),
                    footprint_library: comp.footprint_library.clone(),
                    footprint_name: comp.footprint_name.clone(),
                    value: comp.value.clone(),
                    mpn: comp.mpn.clone(),
                    dnp: comp.dnp,
                    in_bom: comp.in_bom,
                    pin_directions,
                    pin_names,
                    no_connect_pins: comp.no_connect_pins.clone(),
                },
            );
        }

        Ok(NetlistSnapshot {
            project_name: self.project_name.clone(),
            components,
            nets,
            pin_to_net,
        })
    }

    /// Reconstructs a `DesignIr` by parsing a single `.kicad_sch` and its paired `.kicad_pcb`.
    pub fn from_kicad_files(sch_text: &str, pcb_text: &str) -> CadCoreResult<Self> {
        Self::from_kicad_sheets(&[sch_text], pcb_text)
    }

    /// Reconstructs a `DesignIr` from one or more hierarchical `.kicad_sch` sheets and a paired `.kicad_pcb`.
    pub fn from_kicad_sheets(sheet_texts: &[&str], pcb_text: &str) -> CadCoreResult<Self> {
        if sheet_texts.is_empty() {
            return Err(CadCoreError::KicadFormat {
                kind: "kicad_sch".to_owned(),
                message: "at least one schematic sheet is required".to_owned(),
            });
        }
        let mut parsed_sheets = Vec::with_capacity(sheet_texts.len());
        for text in sheet_texts {
            parsed_sheets.push(parse_kicad_sch(text)?);
        }
        let parsed_pcb = parse_kicad_pcb(pcb_text)?;

        let root_sheet = &parsed_sheets[0];
        let project_name = root_sheet
            .project_name
            .clone()
            .or_else(|| root_sheet.title.clone())
            .filter(|name| !name.trim().is_empty())
            .unwrap_or_else(|| "Parsed-KiCad10-Design".to_owned());

        let mut design = Self::new(project_name);
        design.root_sheet_uuid = root_sheet.uuid.clone();
        design.board_finish = parsed_pcb.board_finish.clone();
        design.tracks = parsed_pcb.tracks.clone();
        design.arcs = parsed_pcb.arcs.clone();
        design.vias = parsed_pcb.vias.clone();
        design.zones = parsed_pcb.zones.clone();
        design.keepouts = parsed_pcb.keepouts.clone();
        design.board_outline =
            chain_edge_cuts_polygon(&parsed_pcb.edge_cuts, &parsed_pcb.edge_cut_arcs);

        let mut merged_sch_components: BTreeMap<String, ParsedComponent> = BTreeMap::new();
        for sheet in &parsed_sheets {
            for (lib_id, sym) in &sheet.lib_symbols {
                design.symbols.insert(lib_id.clone(), sym.clone());
            }
            for net_name in sheet.nets.keys() {
                insert_inferred_net(&mut design.nets, net_name);
            }
            for (refdes, comp) in &sheet.components {
                merged_sch_components
                    .entry(refdes.clone())
                    .and_modify(|existing| merge_parsed_component(existing, comp))
                    .or_insert_with(|| comp.clone());
            }
        }
        for net_name in &parsed_pcb.nets {
            insert_inferred_net(&mut design.nets, net_name);
        }

        // Populate `design.footprints` from parsed PCB footprint pad geometry so linting and re-emission keep pads.
        for fp in parsed_pcb.footprints.values() {
            let mut pads = BTreeMap::new();
            for pad in &fp.pads {
                pads.insert(pad.number.clone(), pad.clone());
            }
            design
                .footprints
                .entry(fp.lib_id.clone())
                .or_insert_with(|| FootprintDef {
                    library: fp.library.clone(),
                    name: fp.footprint_name.clone(),
                    description: String::new(),
                    courtyard: fp.courtyard,
                    model_3d_path: fp.model_3d_path.clone(),
                    pads,
                });
        }

        for (refdes, sch_comp) in &merged_sch_components {
            let pcb_fp = parsed_pcb.footprints.get(refdes);
            let (fp_lib, fp_name) = if let Some(fp) = pcb_fp {
                (fp.library.clone(), fp.footprint_name.clone())
            } else {
                split_lib_id(&sch_comp.footprint)
            };

            let mut pin_nets = sch_comp.pin_nets.clone();
            if let Some(fp) = pcb_fp {
                for (pad, net) in &fp.pad_nets {
                    pin_nets.entry(pad.clone()).or_insert_with(|| net.clone());
                }
            }

            design.components.insert(
                refdes.clone(),
                ComponentInstance {
                    refdes: refdes.clone(),
                    library: sch_comp.library.clone(),
                    symbol_name: sch_comp.symbol_name.clone(),
                    footprint_library: fp_lib,
                    footprint_name: fp_name,
                    value: sch_comp.value.clone(),
                    mpn: sch_comp.mpn.clone(),
                    manufacturer: sch_comp.manufacturer.clone(),
                    dnp: sch_comp.dnp,
                    in_bom: sch_comp.in_bom,
                    on_board: sch_comp.on_board,
                    sch_position: sch_comp.at,
                    sch_angle_deg: sch_comp.angle_deg,
                    pcb_position: pcb_fp.map_or(PointMm::new(0.0, 0.0), |fp| fp.at),
                    pcb_angle_deg: pcb_fp.map_or(0.0, |fp| fp.angle_deg),
                    pcb_layer: pcb_fp.map_or(CopperLayer::FrontCu, |fp| fp.layer),
                    pin_nets,
                    no_connect_pins: sch_comp.no_connect_pins.clone(),
                    properties: sch_comp.properties.clone(),
                },
            );
        }

        // Preserve PCB-only mechanical/fiducial footprints absent from schematic sheets.
        for (refdes, fp) in &parsed_pcb.footprints {
            if design.components.contains_key(refdes) {
                continue;
            }
            design.components.insert(
                refdes.clone(),
                ComponentInstance {
                    refdes: refdes.clone(),
                    library: fp.library.clone(),
                    symbol_name: fp.footprint_name.clone(),
                    footprint_library: fp.library.clone(),
                    footprint_name: fp.footprint_name.clone(),
                    value: fp.value.clone(),
                    mpn: None,
                    manufacturer: None,
                    dnp: true,
                    in_bom: false,
                    on_board: true,
                    sch_position: PointMm::new(0.0, 0.0),
                    sch_angle_deg: 0.0,
                    pcb_position: fp.at,
                    pcb_angle_deg: fp.angle_deg,
                    pcb_layer: fp.layer,
                    pin_nets: fp.pad_nets.clone(),
                    no_connect_pins: BTreeSet::new(),
                    properties: BTreeMap::new(),
                },
            );
        }

        Ok(design)
    }
}

/// Inserts a parsed net into `nets` if non-empty, inferring power-rail status from naming conventions.
fn insert_inferred_net(nets: &mut BTreeMap<String, NetDef>, net_name: &str) {
    if net_name.is_empty() {
        return;
    }
    nets.entry(net_name.to_owned()).or_insert_with(|| NetDef {
        name: net_name.to_owned(),
        net_class: None,
        is_power: net_name == "GND"
            || net_name.contains("VBUS")
            || net_name.contains("3V3")
            || net_name.contains("5V"),
    });
}

/// Merges pin nets, NC pins, and custom properties from a secondary schematic unit into `target`.
fn merge_parsed_component(target: &mut ParsedComponent, other: &ParsedComponent) {
    for (pin, net) in &other.pin_nets {
        target
            .pin_nets
            .entry(pin.clone())
            .or_insert_with(|| net.clone());
    }
    for pin in &other.no_connect_pins {
        target.no_connect_pins.insert(pin.clone());
    }
    for (key, value) in &other.properties {
        target
            .properties
            .entry(key.clone())
            .or_insert_with(|| value.clone());
    }
}

/// Chains unordered `Edge.Cuts` line segments and corner arcs into a single ordered contour polygon.
fn chain_edge_cuts_polygon(
    lines: &[(PointMm, PointMm)],
    arcs: &[(PointMm, PointMm, PointMm)],
) -> Vec<PointMm> {
    let mut edges: Vec<(PointMm, Option<PointMm>, PointMm)> = lines
        .iter()
        .map(|&(start, end)| (start, None, end))
        .collect();
    for &(start, mid, end) in arcs {
        edges.push((start, Some(mid), end));
    }
    let Some((first_start, first_mid, first_end)) = edges.first().copied() else {
        return Vec::new();
    };
    let mut used = vec![false; edges.len()];
    used[0] = true;

    let mut contour = vec![first_start];
    if let Some(mid) = first_mid {
        contour.push(mid);
    }
    let mut current = first_end;

    for _ in 1..edges.len() {
        let mut next_edge = None;
        for (idx, &(a, mid, b)) in edges.iter().enumerate() {
            if used[idx] {
                continue;
            }
            if current.approx_eq(a, 1e-2) {
                next_edge = Some((idx, mid, b));
                break;
            }
            if current.approx_eq(b, 1e-2) {
                next_edge = Some((idx, mid, a));
                break;
            }
        }
        let Some((idx, mid, next_pt)) = next_edge else {
            break;
        };
        used[idx] = true;
        if !contour
            .last()
            .is_some_and(|prev| prev.approx_eq(current, 1e-3))
        {
            contour.push(current);
        }
        if let Some(mid_pt) = mid {
            contour.push(mid_pt);
        }
        current = next_pt;
    }

    if !current.approx_eq(first_start, 1e-2)
        && !contour
            .last()
            .is_some_and(|prev| prev.approx_eq(current, 1e-3))
    {
        contour.push(current);
    }
    contour
}

//! Shared deterministic KiCad 10 ECAD intermediate representation (`DesignIr`) and round-trip parsers.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::error::{CadCoreError, CadCoreResult};
use crate::sexpr::{Sexpr, parse_sexpr};
use crate::units::{PointMm, RectMm, point_to_segment_distance_mm};
use crate::uuid5::{hierarchical_path, owo_kicad_uuid, sheet_instance_path};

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
fn parse_kicad_root(input: &str, expected_tag: &str) -> CadCoreResult<(Sexpr, u32)> {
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
fn parse_at_xyz(node: &Sexpr) -> Option<(PointMm, f64)> {
    let at = node.find_child("at")?;
    let x = at.items().get(1)?.as_f64()?;
    let y = at.items().get(2)?.as_f64()?;
    let angle = at.items().get(3).and_then(Sexpr::as_f64).unwrap_or(0.0);
    Some((PointMm::new(x, y), angle))
}

/// Extracts `(x, y)` from a KiCad `(tag x y)` child form.
fn parse_xy_child(node: &Sexpr, tag: &str) -> Option<PointMm> {
    let child = node.find_child(tag)?;
    let x = child.items().get(1)?.as_f64()?;
    let y = child.items().get(2)?.as_f64()?;
    Some(PointMm::new(x, y))
}

/// Extracts a `(property "<name>" "<value>" ...)` value from a symbol or footprint node.
fn find_property(node: &Sexpr, prop_name: &str) -> Option<String> {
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
fn collect_custom_properties(node: &Sexpr) -> BTreeMap<String, String> {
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
fn parse_kicad_bool(node: &Sexpr, tag: &str, default: bool) -> bool {
    match node.child_str(tag) {
        Some("yes") => true,
        Some("no") => false,
        _ => default,
    }
}

/// Parses an embedded or library `(symbol "<id>" ...)` definition into a `SymbolDef`.
fn parse_symbol_def(sym_node: &Sexpr) -> Option<(String, SymbolDef)> {
    let raw_id = sym_node.items().get(1)?.as_str()?;
    let (library, name) = split_lib_id(raw_id);
    let mut pins = BTreeMap::new();

    // Pins may sit directly inside the symbol or inside unit sub-symbols (`NAME_0_1`, `NAME_1_1`).
    for sub in sym_node.find_children("symbol") {
        collect_symbol_pins(sub, &mut pins);
    }
    collect_symbol_pins(sym_node, &mut pins);

    let reference_prefix = find_property(sym_node, "Reference").unwrap_or_else(|| "U".to_owned());
    let default_value = find_property(sym_node, "Value").unwrap_or_default();
    let footprint = find_property(sym_node, "Footprint").unwrap_or_default();
    let datasheet = find_property(sym_node, "Datasheet").unwrap_or_default();
    let description = find_property(sym_node, "Description").unwrap_or_default();
    let mpn = find_property(sym_node, "MPN").filter(|val| !val.is_empty());
    let manufacturer = find_property(sym_node, "MANUFACTURER").filter(|val| !val.is_empty());

    let def = SymbolDef {
        library,
        name,
        reference_prefix,
        default_value,
        footprint,
        datasheet,
        description,
        mpn,
        manufacturer,
        is_power: sym_node.find_child("power").is_some(),
        in_bom: parse_kicad_bool(sym_node, "in_bom", true),
        on_board: parse_kicad_bool(sym_node, "on_board", true),
        in_pos_files: parse_kicad_bool(sym_node, "in_pos_files", true),
        pins,
    };
    Some((raw_id.to_owned(), def))
}

/// Collects `(pin <dir> <shape> (at x y angle) (length l) (name ...) (number ...))` definitions.
fn collect_symbol_pins(node: &Sexpr, pins: &mut BTreeMap<String, SymbolPinDef>) {
    for pin in node.find_children("pin") {
        let dir_kw = pin
            .items()
            .get(1)
            .and_then(Sexpr::as_str)
            .unwrap_or("unspecified");
        let direction =
            PinDirection::from_kicad_keyword(dir_kw).unwrap_or(PinDirection::Unspecified);
        let (at, angle_deg) = parse_at_xyz(pin).unwrap_or((PointMm::new(0.0, 0.0), 0.0));
        let length_mm = pin.child_f64("length").unwrap_or(2.54);
        let name = pin.child_str("name").unwrap_or_default().to_owned();
        let Some(number) = pin.child_str("number").map(str::to_owned) else {
            continue;
        };
        pins.insert(
            number.clone(),
            SymbolPinDef {
                number,
                name,
                direction,
                at,
                angle_deg,
                length_mm,
            },
        );
    }
}

/// Quantized 0.01 mm integer coordinate key for deterministic wire/pin connectivity union-find.
type GridKey = (i64, i64);

/// Quantizes a millimeter coordinate onto a 0.01 mm integer grid key.
fn quantize_point(pt: PointMm) -> GridKey {
    ((pt.x * 100.0).round() as i64, (pt.y * 100.0).round() as i64)
}

/// Disjoint-set union over quantized schematic coordinates.
struct CoordUnionFind {
    parent: BTreeMap<GridKey, GridKey>,
}

impl CoordUnionFind {
    /// Creates an empty disjoint-set structure.
    const fn new() -> Self {
        Self {
            parent: BTreeMap::new(),
        }
    }

    /// Finds the canonical representative coordinate for `key` with path compression.
    fn find(&mut self, key: GridKey) -> GridKey {
        let mut current = key;
        while let Some(&next) = self.parent.get(&current) {
            if next == current {
                break;
            }
            current = next;
        }
        self.parent.entry(key).or_insert(current);
        let mut walk = key;
        while let Some(&next) = self.parent.get(&walk) {
            if next == current {
                break;
            }
            self.parent.insert(walk, current);
            walk = next;
        }
        current
    }

    /// Unions the equivalence classes of `a` and `b` deterministically by lexicographic minimum.
    fn union(&mut self, a: GridKey, b: GridKey) {
        let ra = self.find(a);
        let rb = self.find(b);
        if ra != rb {
            if ra < rb {
                self.parent.insert(rb, ra);
            } else {
                self.parent.insert(ra, rb);
            }
        }
    }
}

/// Parses a KiCad 10 `.kicad_sch` document, resolving wires, T-junctions, labels, power symbols, and sub-sheets.
pub fn parse_kicad_sch(input: &str) -> CadCoreResult<ParsedSchematic> {
    let (root, version) = parse_kicad_root(input, "kicad_sch")?;
    let root_uuid = root.child_str("uuid").unwrap_or_default().to_owned();
    let title = root
        .find_child("title_block")
        .and_then(|tb| tb.child_str("title"))
        .map(str::to_owned);

    let mut lib_symbols = BTreeMap::new();
    if let Some(lib_sym_node) = root.find_child("lib_symbols") {
        for sym in lib_sym_node.find_children("symbol") {
            if let Some((lib_id, def)) = parse_symbol_def(sym) {
                lib_symbols.insert(lib_id, def);
            }
        }
    }

    let mut sheets = Vec::new();
    for sheet in root.find_children("sheet") {
        let name = find_property(sheet, "Sheetname").unwrap_or_default();
        let file = find_property(sheet, "Sheetfile").unwrap_or_default();
        let uuid = sheet.child_str("uuid").unwrap_or_default().to_owned();
        if !file.is_empty() || !name.is_empty() {
            sheets.push(ParsedSheetRef { name, file, uuid });
        }
    }

    let mut uf = CoordUnionFind::new();
    let mut wire_segments: Vec<(PointMm, PointMm)> = Vec::new();
    for wire in root.find_children("wire") {
        let coords = parse_pts_polygon(wire);
        for pair in coords.windows(2) {
            uf.union(quantize_point(pair[0]), quantize_point(pair[1]));
            wire_segments.push((pair[0], pair[1]));
        }
    }

    // Collect explicit `(junction (at x y))` points, labels, and power pin coordinates so mid-wire T-junctions resolve.
    let mut junction_points: Vec<PointMm> = Vec::new();
    for junction in root.find_children("junction") {
        if let Some((pt, _)) = parse_at_xyz(junction) {
            junction_points.push(pt);
        }
    }

    let mut coord_labels: Vec<(PointMm, String)> = Vec::new();
    for tag in ["label", "global_label", "hierarchical_label"] {
        for lbl in root.find_children(tag) {
            let Some(name) = lbl.items().get(1).and_then(Sexpr::as_str) else {
                continue;
            };
            if let Some((pt, _)) = parse_at_xyz(lbl) {
                coord_labels.push((pt, name.to_owned()));
            }
        }
    }

    let mut no_connects = Vec::new();
    let mut nc_keys = BTreeSet::new();
    for nc in root.find_children("no_connect") {
        if let Some((pt, _)) = parse_at_xyz(nc) {
            no_connects.push(pt);
            nc_keys.insert(quantize_point(pt));
        }
    }

    let mut project_name: Option<String> = None;
    let mut raw_components: Vec<(ParsedComponent, Option<String>)> = Vec::new();
    for sym in root.find_children("symbol") {
        let Some(lib_id) = sym.child_str("lib_id").map(str::to_owned) else {
            continue;
        };
        let (at, angle_deg) = parse_at_xyz(sym).unwrap_or((PointMm::new(0.0, 0.0), 0.0));
        let mirror = sym.child_str("mirror").map(str::to_owned);
        let refdes = find_property(sym, "Reference").unwrap_or_default();
        let value = find_property(sym, "Value").unwrap_or_default();
        let is_power_ref =
            refdes.starts_with('#') || lib_symbols.get(&lib_id).is_some_and(|def| def.is_power);

        if is_power_ref {
            if !refdes.starts_with("#FLG") && !value.is_empty() {
                if let Some(def) = lib_symbols.get(&lib_id) {
                    for pin in def.pins.values() {
                        let world = transform_schematic_pin_mirrored(
                            at,
                            angle_deg,
                            mirror.as_deref(),
                            pin.at,
                        );
                        coord_labels.push((world, value.clone()));
                    }
                } else {
                    coord_labels.push((at, value.clone()));
                }
            }
            continue;
        }

        if project_name.is_none() {
            project_name = extract_symbol_project_name(sym);
        }

        let (library, symbol_name) = split_lib_id(&lib_id);
        let footprint = find_property(sym, "Footprint").unwrap_or_default();
        let mpn = find_property(sym, "MPN").filter(|v| !v.is_empty());
        let manufacturer = find_property(sym, "MANUFACTURER").filter(|v| !v.is_empty());
        let uuid = sym.child_str("uuid").unwrap_or_default().to_owned();
        let dnp = parse_kicad_bool(sym, "dnp", false);
        let in_bom = parse_kicad_bool(sym, "in_bom", true);
        let on_board = parse_kicad_bool(sym, "on_board", true);
        let properties = collect_custom_properties(sym);

        let sheet_path = extract_symbol_sheet_path(sym)
            .unwrap_or_else(|| hierarchical_path(&[root_uuid.as_str()]));
        let instance_path = hierarchical_path(&[sheet_path.as_str(), uuid.as_str()]);

        raw_components.push((
            ParsedComponent {
                refdes,
                lib_id,
                library,
                symbol_name,
                value,
                footprint,
                mpn,
                manufacturer,
                uuid,
                instance_path,
                at,
                angle_deg,
                dnp,
                in_bom,
                on_board,
                pin_nets: BTreeMap::new(),
                no_connect_pins: BTreeSet::new(),
                properties,
            },
            mirror,
        ));
    }

    // Union any junction or label coordinate that sits on the interior of a wire segment (KiCad mid-wire T-junctions).
    for &pt in &junction_points {
        let key = quantize_point(pt);
        for &(a, b) in &wire_segments {
            if point_to_segment_distance_mm(pt, a, b) <= 0.02 {
                uf.union(key, quantize_point(a));
            }
        }
    }
    for (pt, _) in &coord_labels {
        let key = quantize_point(*pt);
        for &(a, b) in &wire_segments {
            if point_to_segment_distance_mm(*pt, a, b) <= 0.02 {
                uf.union(key, quantize_point(a));
            }
        }
    }

    // Also attach symbol pins sitting directly on a wire interior.
    for (comp, mirror) in &raw_components {
        if let Some(sym_def) = lib_symbols.get(&comp.lib_id) {
            for pin_def in sym_def.pins.values() {
                let world = transform_schematic_pin_mirrored(
                    comp.at,
                    comp.angle_deg,
                    mirror.as_deref(),
                    pin_def.at,
                );
                let key = quantize_point(world);
                for &(a, b) in &wire_segments {
                    if point_to_segment_distance_mm(world, a, b) <= 0.02 {
                        uf.union(key, quantize_point(a));
                    }
                }
            }
        }
    }

    let mut root_to_net: BTreeMap<GridKey, String> = BTreeMap::new();
    for (coord, net_name) in coord_labels {
        let root_key = uf.find(quantize_point(coord));
        root_to_net.entry(root_key).or_insert(net_name);
    }

    let mut components: BTreeMap<String, ParsedComponent> = BTreeMap::new();
    let mut nets: BTreeMap<String, BTreeSet<PinRef>> = BTreeMap::new();
    for (mut comp, mirror) in raw_components {
        if let Some(sym_def) = lib_symbols.get(&comp.lib_id) {
            for (pin_num, pin_def) in &sym_def.pins {
                let world = transform_schematic_pin_mirrored(
                    comp.at,
                    comp.angle_deg,
                    mirror.as_deref(),
                    pin_def.at,
                );
                let key = quantize_point(world);
                if nc_keys.contains(&key) {
                    comp.no_connect_pins.insert(pin_num.clone());
                }
                let root_key = uf.find(key);
                if let Some(net_name) = root_to_net.get(&root_key) {
                    comp.pin_nets.insert(pin_num.clone(), net_name.clone());
                    nets.entry(net_name.clone())
                        .or_default()
                        .insert(PinRef::new(comp.refdes.clone(), pin_num.clone()));
                }
            }
        }
        if !comp.refdes.is_empty() {
            components
                .entry(comp.refdes.clone())
                .and_modify(|existing| merge_parsed_component(existing, &comp))
                .or_insert(comp);
        }
    }

    Ok(ParsedSchematic {
        version,
        uuid: root_uuid,
        project_name,
        title,
        lib_symbols,
        sheets,
        components,
        nets,
        no_connects,
    })
}

/// Extracts the sheet path from a KiCad 10 `(instances (project "..." (path "/..." ...)))` block.
fn extract_symbol_sheet_path(sym: &Sexpr) -> Option<String> {
    let instances = sym.find_child("instances")?;
    let project = instances.find_child("project")?;
    let path_node = project.find_child("path")?;
    path_node.items().get(1)?.as_str().map(str::to_owned)
}

/// Extracts the project name from a KiCad 10 `(instances (project "<name>" ...))` block.
fn extract_symbol_project_name(sym: &Sexpr) -> Option<String> {
    let instances = sym.find_child("instances")?;
    let project = instances.find_child("project")?;
    project
        .items()
        .get(1)?
        .as_str()
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
}

/// Parses a `(pts (xy x y) ...)` list into a vector of `PointMm`.
fn parse_pts_polygon(parent: &Sexpr) -> Vec<PointMm> {
    let Some(pts) = parent.find_child("pts") else {
        return Vec::new();
    };
    pts.find_children("xy")
        .filter_map(|xy| {
            let x = xy.items().get(1)?.as_f64()?;
            let y = xy.items().get(2)?.as_f64()?;
            Some(PointMm::new(x, y))
        })
        .collect()
}

/// Resolves a KiCad `(net ...)` child supporting KiCad 10 `(net "NAME")` and legacy `(net 1 "NAME")` / `(net 1)`.
fn resolve_net_child(node: &Sexpr, legacy_net_table: &BTreeMap<i64, String>) -> Option<String> {
    if let Some(net_name) = node.child_str("net_name")
        && !net_name.is_empty()
    {
        return Some(net_name.to_owned());
    }
    let net_node = node.find_child("net")?;
    if let Some(name) = net_node.items().get(2).and_then(Sexpr::as_str) {
        return (!name.is_empty()).then(|| name.to_owned());
    }
    let arg = net_node.items().get(1)?;
    // Only treat unquoted integer symbols as legacy net IDs so KiCad 10 quoted `(net "5")` stays literal.
    if arg.is_symbol()
        && let Some(id) = arg.as_i64()
    {
        return legacy_net_table.get(&id).filter(|s| !s.is_empty()).cloned();
    }
    arg.as_str().filter(|s| !s.is_empty()).map(str::to_owned)
}

/// Parses stackup finish metadata from a KiCad 10 `(setup (stackup ...))` block.
fn parse_board_finish(root: &Sexpr) -> BoardFinish {
    let mut finish = BoardFinish::owo_black_and_gold();
    if let Some(general) = root.find_child("general")
        && let Some(thickness) = general.child_f64("thickness")
    {
        finish.thickness_mm = thickness;
    }
    if let Some(layers) = root.find_child("layers") {
        let cu_count = layers
            .items()
            .iter()
            .skip(1)
            .filter(|entry| {
                entry
                    .items()
                    .get(1)
                    .and_then(Sexpr::as_str)
                    .is_some_and(|name| name.ends_with(".Cu"))
            })
            .count();
        if cu_count > 0 {
            finish.layer_count = u8::try_from(cu_count).unwrap_or(u8::MAX);
        }
    }
    if let Some(setup) = root.find_child("setup")
        && let Some(stackup) = setup.find_child("stackup")
    {
        if let Some(cu_finish) = stackup.child_str("copper_finish") {
            finish.copper_finish = cu_finish.to_owned();
        }
        for layer in stackup.find_children("layer") {
            let layer_name = layer.items().get(1).and_then(Sexpr::as_str);
            let color = layer.child_str("color");
            match (layer_name, color) {
                (Some("F.Mask" | "B.Mask"), Some(col)) => finish.solder_mask_color = col.to_owned(),
                (Some("F.SilkS" | "B.SilkS" | "F.Silkscreen" | "B.Silkscreen"), Some(col)) => {
                    finish.silkscreen_color = col.to_owned();
                }
                _ => {}
            }
        }
    }
    finish
}

/// Inserts a KiCad copper layer name (including `"*.Cu"` and `"F&B.Cu"` wildcards) into `target`.
fn insert_keepout_layer_token(token: &str, target: &mut BTreeSet<CopperLayer>) {
    match token {
        "*.Cu" => {
            for layer in CopperLayer::all_four() {
                target.insert(layer);
            }
        }
        "F&B.Cu" => {
            target.insert(CopperLayer::FrontCu);
            target.insert(CopperLayer::BackCu);
        }
        other => {
            if let Some(layer) = CopperLayer::from_kicad_name(other) {
                target.insert(layer);
            }
        }
    }
}

/// Parses a `(pad ...)` S-expression inside a PCB footprint into a `PadDef`.
fn parse_pad_def(pad: &Sexpr, fp_angle_deg: f64) -> Option<PadDef> {
    let number = pad.items().get(1)?.as_str()?.to_owned();
    let kind = pad
        .items()
        .get(2)
        .and_then(Sexpr::as_str)
        .and_then(PadKind::from_kicad_keyword)
        .unwrap_or(PadKind::Smd);
    let shape = pad
        .items()
        .get(3)
        .and_then(Sexpr::as_str)
        .and_then(PadShape::from_kicad_keyword)
        .unwrap_or(PadShape::RoundRect);
    let (at, abs_angle_deg) = parse_at_xyz(pad).unwrap_or((PointMm::new(0.0, 0.0), fp_angle_deg));
    let local_angle_deg = (abs_angle_deg - fp_angle_deg).rem_euclid(360.0);
    let (size_x_mm, size_y_mm) = pad
        .find_child("size")
        .and_then(|s| Some((s.items().get(1)?.as_f64()?, s.items().get(2)?.as_f64()?)))
        .unwrap_or((0.5, 0.5));
    let drill_mm = pad.child_f64("drill");
    let layers = pad
        .find_child("layers")
        .map(|node| {
            node.items()
                .iter()
                .skip(1)
                .filter_map(|item| item.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();

    Some(PadDef {
        number,
        kind,
        shape,
        at,
        angle_deg: local_angle_deg,
        size_x_mm,
        size_y_mm,
        drill_mm,
        layers,
    })
}

/// Computes an optional courtyard bounding box from `F.CrtYd` / `B.CrtYd` `fp_line` / `fp_rect` primitives.
fn parse_footprint_courtyard(fp: &Sexpr) -> Option<RectMm> {
    let mut xs = Vec::new();
    let mut ys = Vec::new();
    for tag in ["fp_line", "fp_rect"] {
        for item in fp.find_children(tag) {
            if matches!(
                item.child_str("layer"),
                Some("F.CrtYd" | "B.CrtYd" | "F.Courtyard" | "B.Courtyard")
            ) && let (Some(a), Some(b)) =
                (parse_xy_child(item, "start"), parse_xy_child(item, "end"))
            {
                xs.push(a.x);
                xs.push(b.x);
                ys.push(a.y);
                ys.push(b.y);
            }
        }
    }
    let min_x = xs.iter().copied().reduce(f64::min)?;
    let max_x = xs.iter().copied().reduce(f64::max)?;
    let min_y = ys.iter().copied().reduce(f64::min)?;
    let max_y = ys.iter().copied().reduce(f64::max)?;
    Some(RectMm::new(min_x, min_y, max_x, max_y))
}

/// Parses a KiCad 10 `.kicad_pcb` document.
pub fn parse_kicad_pcb(input: &str) -> CadCoreResult<ParsedBoard> {
    let (root, version) = parse_kicad_root(input, "kicad_pcb")?;
    let board_finish = parse_board_finish(&root);

    let mut legacy_net_table = BTreeMap::new();
    let mut nets = BTreeSet::new();
    for net_decl in root.find_children("net") {
        if let (Some(id), Some(name)) = (
            net_decl.items().get(1).and_then(Sexpr::as_i64),
            net_decl.items().get(2).and_then(Sexpr::as_str),
        ) {
            legacy_net_table.insert(id, name.to_owned());
            if !name.is_empty() {
                nets.insert(name.to_owned());
            }
        }
    }

    let mut footprints = BTreeMap::new();
    for fp in root.find_children("footprint") {
        let Some(lib_id) = fp.items().get(1).and_then(Sexpr::as_str) else {
            continue;
        };
        let (library, footprint_name) = split_lib_id(lib_id);
        let refdes = find_property(fp, "Reference").unwrap_or_default();
        let value = find_property(fp, "Value").unwrap_or_default();
        let uuid = fp.child_str("uuid").unwrap_or_default().to_owned();
        let path = fp.child_str("path").map(str::to_owned);
        let layer = fp
            .child_str("layer")
            .and_then(CopperLayer::from_kicad_name)
            .unwrap_or(CopperLayer::FrontCu);
        let (at, angle_deg) = parse_at_xyz(fp).unwrap_or((PointMm::new(0.0, 0.0), 0.0));
        let courtyard = parse_footprint_courtyard(fp);
        let model_3d_path = fp
            .find_child("model")
            .and_then(|m| m.items().get(1))
            .and_then(Sexpr::as_str)
            .map(str::to_owned);

        let mut pad_nets = BTreeMap::new();
        let mut pads = Vec::new();
        for pad in fp.find_children("pad") {
            let Some(pad_num) = pad.items().get(1).and_then(Sexpr::as_str) else {
                continue;
            };
            if let Some(pad_def) = parse_pad_def(pad, angle_deg)
                && !pad_def.number.is_empty()
            {
                pads.push(pad_def);
            }
            if let Some(net_name) = resolve_net_child(pad, &legacy_net_table) {
                nets.insert(net_name.clone());
                if !pad_num.is_empty() {
                    pad_nets.insert(pad_num.to_owned(), net_name);
                }
            }
        }

        if !refdes.is_empty() {
            footprints.insert(
                refdes.clone(),
                ParsedFootprint {
                    refdes,
                    lib_id: lib_id.to_owned(),
                    library,
                    footprint_name,
                    value,
                    uuid,
                    path,
                    layer,
                    at,
                    angle_deg,
                    pad_nets,
                    pads,
                    courtyard,
                    model_3d_path,
                },
            );
        }
    }

    let mut tracks = Vec::new();
    for seg in root.find_children("segment") {
        let (Some(start), Some(end)) = (parse_xy_child(seg, "start"), parse_xy_child(seg, "end"))
        else {
            continue;
        };
        let width_mm = seg.child_f64("width").unwrap_or(0.15);
        let Some(layer) = seg
            .child_str("layer")
            .and_then(CopperLayer::from_kicad_name)
        else {
            continue;
        };
        let net = resolve_net_child(seg, &legacy_net_table).unwrap_or_default();
        if !net.is_empty() {
            nets.insert(net.clone());
        }
        tracks.push(TrackSegment {
            start,
            end,
            width_mm,
            layer,
            net,
        });
    }

    let mut arcs = Vec::new();
    for arc in root.find_children("arc") {
        let (Some(start), Some(mid), Some(end)) = (
            parse_xy_child(arc, "start"),
            parse_xy_child(arc, "mid"),
            parse_xy_child(arc, "end"),
        ) else {
            continue;
        };
        let width_mm = arc.child_f64("width").unwrap_or(0.15);
        let Some(layer) = arc
            .child_str("layer")
            .and_then(CopperLayer::from_kicad_name)
        else {
            continue;
        };
        let net = resolve_net_child(arc, &legacy_net_table).unwrap_or_default();
        if !net.is_empty() {
            nets.insert(net.clone());
        }
        arcs.push(TrackArc {
            start,
            mid,
            end,
            width_mm,
            layer,
            net,
        });
    }

    let mut vias = Vec::new();
    for via in root.find_children("via") {
        let Some((at, _)) = parse_at_xyz(via) else {
            continue;
        };
        let size_mm = via.child_f64("size").unwrap_or(0.55);
        let drill_mm = via.child_f64("drill").unwrap_or(0.30);
        let layers_pair = via
            .find_child("layers")
            .and_then(|node| {
                let l1 = node
                    .items()
                    .get(1)
                    .and_then(Sexpr::as_str)
                    .and_then(CopperLayer::from_kicad_name)?;
                let l2 = node
                    .items()
                    .get(2)
                    .and_then(Sexpr::as_str)
                    .and_then(CopperLayer::from_kicad_name)?;
                Some((l1, l2))
            })
            .unwrap_or((CopperLayer::FrontCu, CopperLayer::BackCu));
        let net = resolve_net_child(via, &legacy_net_table).unwrap_or_default();
        if !net.is_empty() {
            nets.insert(net.clone());
        }
        vias.push(ViaDef {
            at,
            size_mm,
            drill_mm,
            layers: layers_pair,
            net,
        });
    }

    let mut zones = Vec::new();
    let mut keepouts = Vec::new();
    for zone in root.find_children("zone") {
        let polygon = zone
            .find_child("polygon")
            .map(parse_pts_polygon)
            .unwrap_or_default();
        if let Some(ko) = zone.find_child("keepout") {
            let mut layers = BTreeSet::new();
            if let Some(single) = zone.child_str("layer") {
                insert_keepout_layer_token(single, &mut layers);
            }
            if let Some(multi) = zone.find_child("layers") {
                for item in multi.items().iter().skip(1) {
                    if let Some(tok) = item.as_str() {
                        insert_keepout_layer_token(tok, &mut layers);
                    }
                }
            }
            keepouts.push(KeepoutZone {
                name: zone.child_str("name").unwrap_or("KEEPOUT").to_owned(),
                layers,
                disallow_tracks: ko.child_str("tracks") == Some("not_allowed"),
                disallow_vias: ko.child_str("vias") == Some("not_allowed"),
                disallow_pads: ko.child_str("pads") == Some("not_allowed"),
                disallow_copperpour: ko.child_str("copperpour") == Some("not_allowed"),
                disallow_footprints: ko.child_str("footprints") == Some("not_allowed"),
                polygon,
            });
        } else if let Some(layer) = zone
            .child_str("layer")
            .and_then(CopperLayer::from_kicad_name)
        {
            let net = resolve_net_child(zone, &legacy_net_table).unwrap_or_default();
            if !net.is_empty() {
                nets.insert(net.clone());
            }
            let priority = zone
                .child_str("priority")
                .and_then(|v| v.parse::<u32>().ok())
                .unwrap_or(0);
            let clearance_mm = zone
                .find_child("connect_pads")
                .and_then(|cp| cp.child_f64("clearance"))
                .unwrap_or(0.20);
            let min_thickness_mm = zone.child_f64("min_thickness").unwrap_or(0.10);
            let filled_polygons = zone
                .find_children("filled_polygon")
                .map(parse_pts_polygon)
                .filter(|poly| !poly.is_empty())
                .collect();
            zones.push(CopperZone {
                name: zone.child_str("name").map(str::to_owned),
                net,
                layer,
                priority,
                clearance_mm,
                min_thickness_mm,
                polygon,
                filled_polygons,
            });
        }
    }

    let mut edge_cuts = Vec::new();
    for gr_line in root.find_children("gr_line") {
        if gr_line.child_str("layer") == Some("Edge.Cuts")
            && let (Some(start), Some(end)) = (
                parse_xy_child(gr_line, "start"),
                parse_xy_child(gr_line, "end"),
            )
        {
            edge_cuts.push((start, end));
        }
    }
    for gr_rect in root.find_children("gr_rect") {
        if gr_rect.child_str("layer") == Some("Edge.Cuts")
            && let (Some(start), Some(end)) = (
                parse_xy_child(gr_rect, "start"),
                parse_xy_child(gr_rect, "end"),
            )
        {
            let p1 = start;
            let p2 = PointMm::new(end.x, start.y);
            let p3 = end;
            let p4 = PointMm::new(start.x, end.y);
            edge_cuts.extend([(p1, p2), (p2, p3), (p3, p4), (p4, p1)]);
        }
    }
    let mut edge_cut_arcs = Vec::new();
    for gr_arc in root.find_children("gr_arc") {
        if gr_arc.child_str("layer") == Some("Edge.Cuts")
            && let (Some(start), Some(mid), Some(end)) = (
                parse_xy_child(gr_arc, "start"),
                parse_xy_child(gr_arc, "mid"),
                parse_xy_child(gr_arc, "end"),
            )
        {
            edge_cut_arcs.push((start, mid, end));
        }
    }

    Ok(ParsedBoard {
        version,
        board_finish,
        footprints,
        nets,
        tracks,
        arcs,
        vias,
        zones,
        keepouts,
        edge_cuts,
        edge_cut_arcs,
    })
}

/// Parses a KiCad 10 exported S-expression netlist (`.net`) into a `NetlistSnapshot`.
pub fn parse_kicad_netlist(input: &str) -> CadCoreResult<NetlistSnapshot> {
    let root = parse_sexpr(input)?;
    if root.head() != Some("export") {
        return Err(CadCoreError::KicadFormat {
            kind: "kicad_netlist".to_owned(),
            message: format!("expected '(export ...)' root, got {:?}", root.head()),
        });
    }

    let mut components = BTreeMap::new();
    if let Some(comps_node) = root.find_child("components") {
        for comp in comps_node.find_children("comp") {
            let Some(refdes) = comp.child_str("ref").map(str::to_owned) else {
                continue;
            };
            let value = comp.child_str("value").unwrap_or_default().to_owned();
            let fp_raw = comp.child_str("footprint").unwrap_or_default();
            let (footprint_library, footprint_name) = split_lib_id(fp_raw);
            let (library, symbol_name) = comp
                .find_child("libsource")
                .map(|src| {
                    (
                        src.child_str("lib").unwrap_or_default().to_owned(),
                        src.child_str("part").unwrap_or_default().to_owned(),
                    )
                })
                .unwrap_or_default();

            let mut mpn = None;
            if let Some(fields) = comp.find_child("fields") {
                for field in fields.find_children("field") {
                    if field.child_str("name") == Some("MPN") {
                        mpn = field
                            .items()
                            .last()
                            .and_then(Sexpr::as_str)
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned);
                    }
                }
            }
            for prop in comp.find_children("property") {
                if prop.child_str("name") == Some("MPN") {
                    mpn = prop
                        .child_str("value")
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned);
                }
            }

            let dnp = comp.find_child("dnp").is_some();
            components.insert(
                refdes.clone(),
                NetlistComponent {
                    refdes,
                    library,
                    symbol_name,
                    footprint_library,
                    footprint_name,
                    value,
                    mpn,
                    dnp,
                    in_bom: !dnp,
                    pin_directions: BTreeMap::new(),
                    pin_names: BTreeMap::new(),
                    no_connect_pins: BTreeSet::new(),
                },
            );
        }
    }

    let mut nets: BTreeMap<String, BTreeSet<PinRef>> = BTreeMap::new();
    let mut pin_to_net: BTreeMap<PinRef, String> = BTreeMap::new();
    if let Some(nets_node) = root.find_child("nets") {
        for net in nets_node.find_children("net") {
            let Some(net_name) = net.child_str("name").map(str::to_owned) else {
                continue;
            };
            // KiCad `.net` files group both explicit NC markers and floating pins under `unconnected-*`;
            // omit them from electrical nets without synthesizing false explicit NC markers.
            let is_unconnected = net_name.starts_with("unconnected-");
            for node in net.find_children("node") {
                let (Some(refdes), Some(pin)) = (node.child_str("ref"), node.child_str("pin"))
                else {
                    continue;
                };
                if let Some(comp) = components.get_mut(refdes) {
                    if let Some(fn_name) = node.child_str("pinfunction")
                        && !fn_name.is_empty()
                    {
                        comp.pin_names.insert(pin.to_owned(), fn_name.to_owned());
                    }
                    if let Some(ptype) = node.child_str("pintype")
                        && let Some(dir) = PinDirection::from_kicad_keyword(ptype)
                    {
                        comp.pin_directions.insert(pin.to_owned(), dir);
                    }
                }
                if !is_unconnected {
                    let pin_ref = PinRef::new(refdes, pin);
                    pin_to_net.insert(pin_ref.clone(), net_name.clone());
                    nets.entry(net_name.clone()).or_default().insert(pin_ref);
                }
            }
        }
    }

    Ok(NetlistSnapshot {
        project_name: "KiCad-Netlist".to_owned(),
        components,
        nets,
        pin_to_net,
    })
}

/// Parses a KiCad `sym-lib-table` or `fp-lib-table` document.
pub fn parse_lib_table(input: &str) -> CadCoreResult<Vec<LibraryTableEntry>> {
    let root = parse_sexpr(input)?;
    if !matches!(root.head(), Some("sym_lib_table" | "fp_lib_table")) {
        return Err(CadCoreError::KicadFormat {
            kind: "lib-table".to_owned(),
            message: format!(
                "expected '(sym_lib_table ...)' or '(fp_lib_table ...)', got {:?}",
                root.head()
            ),
        });
    }

    let mut entries = Vec::new();
    for lib in root.find_children("lib") {
        let name = lib.child_str("name").unwrap_or_default().to_owned();
        let lib_type = lib.child_str("type").unwrap_or("KiCad").to_owned();
        let uri = lib.child_str("uri").unwrap_or_default().to_owned();
        let options = lib.child_str("options").unwrap_or_default().to_owned();
        let description = lib.child_str("descr").unwrap_or_default().to_owned();
        entries.push(LibraryTableEntry {
            name,
            lib_type,
            uri,
            options,
            description,
        });
    }
    Ok(entries)
}

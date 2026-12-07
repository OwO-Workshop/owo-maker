//! Declarative `connectivity-tests.toml` parser and 11-rule circuit-invariant verification engine.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Component, Path};

use serde::{Deserialize, Serialize};

use crate::error::{CadCoreError, CadCoreResult};
use crate::ir::{
    DesignIr, NetlistComponent, NetlistSnapshot, OWO_CUSTOM_LIBRARY_NAME, PinDirection, PinRef,
};
use crate::units::{parse_capacitance_uf, parse_resistance_ohms};

/// Maximum firmware source file size (1 MiB) read by `firmware_pin_lock` to bound memory use.
const MAX_FIRMWARE_FILE_BYTES: u64 = 1_048_576;

/// Default schema version for `connectivity-tests.toml`.
fn default_schema_version() -> u32 {
    1
}

/// Default reference ground net name.
fn default_ground_net() -> String {
    "GND".to_owned()
}

/// Default 1% resistor tolerance for voltage divider worst-case analysis.
fn default_tolerance_pct() -> f64 {
    1.0
}

/// Default bulk decoupling threshold (`1.0 uF`).
fn default_bulk_min_uf() -> f64 {
    1.0
}

/// Default high-frequency bypass threshold (`0.15 uF`).
fn default_hf_max_uf() -> f64 {
    0.15
}

/// Default required OwO custom library nickname.
fn default_required_library() -> String {
    OWO_CUSTOM_LIBRARY_NAME.to_owned()
}

/// Default `true` flag for strict rule options.
fn default_true() -> bool {
    true
}

/// Root document parsed from a `connectivity-tests.toml` file.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConnectivityTestSuite {
    /// Schema version (currently `1`).
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    /// Target board name (for example `"OwO-Terminal-S1-Audio-V3"`).
    pub board: String,
    /// Ordered list of declarative circuit-invariant rules to evaluate.
    #[serde(default)]
    pub rules: Vec<ConnectivityRule>,
}

/// One of the 11 declarative circuit-invariant rule families in `connectivity-tests.toml`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ConnectivityRule {
    /// Rule 1: Assert pin-to-net assignment or same-net equivalence.
    PinAssert(PinAssertRule),
    /// Rule 2: Assert an ordered series path through passives/ESD/muxes between two nets.
    SeriesChain(SeriesChainRule),
    /// Rule 3: Assert explicit NC marker and zero electrical connectivity.
    NoConnect(NoConnectRule),
    /// Rule 4: Assert banned MPNs, devicesets, nets, or connections are absent.
    Forbidden(ForbiddenRule),
    /// Rule 5: Assert net fanout bounds, zero dangling nets, or required pull-up/down.
    NetRule(NetRule),
    /// Rule 6: Assert power-rail capacitance ceiling, decoupling presence, and connected power/control pins.
    PowerRail(PowerRailRule),
    /// Rule 7: Assert a two-terminal component bridges `net_a` and `net_b` with value verification.
    TwoTerminal(TwoTerminalRule),
    /// Rule 8: Assert nominal and worst-case voltage divider bounds (and optional zero tap capacitor).
    VoltageDivider(VoltageDividerRule),
    /// Rule 9: Assert unbroken differential pair P/N continuity with zero single-ended stubs.
    DiffPair(DiffPairRule),
    /// Rule 10: Assert 1:1 parity between C `#define` / QMK `keyboard.json` pin locks and MCU nets.
    FirmwarePinLock(FirmwarePinLockRule),
    /// Rule 11: Assert family passive R/C/L SKU ceilings and 100% `OwO-Custom-Parts` library purity.
    BomConsolidation(BomConsolidationRule),
}

impl ConnectivityRule {
    /// Returns the unique rule identifier.
    #[must_use]
    pub fn id(&self) -> &str {
        match self {
            Self::PinAssert(rule) => &rule.id,
            Self::SeriesChain(rule) => &rule.id,
            Self::NoConnect(rule) => &rule.id,
            Self::Forbidden(rule) => &rule.id,
            Self::NetRule(rule) => &rule.id,
            Self::PowerRail(rule) => &rule.id,
            Self::TwoTerminal(rule) => &rule.id,
            Self::VoltageDivider(rule) => &rule.id,
            Self::DiffPair(rule) => &rule.id,
            Self::FirmwarePinLock(rule) => &rule.id,
            Self::BomConsolidation(rule) => &rule.id,
        }
    }

    /// Returns the canonical snake_case rule kind name.
    #[must_use]
    pub const fn kind_name(&self) -> &'static str {
        match self {
            Self::PinAssert(_) => "pin_assert",
            Self::SeriesChain(_) => "series_chain",
            Self::NoConnect(_) => "no_connect",
            Self::Forbidden(_) => "forbidden",
            Self::NetRule(_) => "net_rule",
            Self::PowerRail(_) => "power_rail",
            Self::TwoTerminal(_) => "two_terminal",
            Self::VoltageDivider(_) => "voltage_divider",
            Self::DiffPair(_) => "diff_pair",
            Self::FirmwarePinLock(_) => "firmware_pin_lock",
            Self::BomConsolidation(_) => "bom_consolidation",
        }
    }

    /// Returns the optional human-readable rule description.
    #[must_use]
    pub fn description(&self) -> &str {
        match self {
            Self::PinAssert(rule) => &rule.description,
            Self::SeriesChain(rule) => &rule.description,
            Self::NoConnect(rule) => &rule.description,
            Self::Forbidden(rule) => &rule.description,
            Self::NetRule(rule) => &rule.description,
            Self::PowerRail(rule) => &rule.description,
            Self::TwoTerminal(rule) => &rule.description,
            Self::VoltageDivider(rule) => &rule.description,
            Self::DiffPair(rule) => &rule.description,
            Self::FirmwarePinLock(rule) => &rule.description,
            Self::BomConsolidation(rule) => &rule.description,
        }
    }
}

/// Rule 1 (`pin_assert`): verifies `(refdes, pin)` is on `expected_net` or shares a net with `same_net` pins.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinAssertRule {
    /// Unique rule identifier.
    pub id: String,
    /// Optional rule explanation.
    #[serde(default)]
    pub description: String,
    /// Primary component reference designator (used with `pin` + `expected_net`).
    pub refdes: Option<String>,
    /// Primary pin number/name (used with `refdes` + `expected_net`).
    pub pin: Option<String>,
    /// Expected net name for `(refdes, pin)` or `same_net`.
    pub expected_net: Option<String>,
    /// Set of pins that must all resolve to the same electrical net.
    #[serde(default)]
    pub same_net: Vec<PinRef>,
    /// Optional net name the pin(s) must NOT be connected to.
    pub forbidden_net: Option<String>,
}

/// One step in a `series_chain` path.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SeriesStep {
    /// Exact reference designator, if pinned.
    pub refdes: Option<String>,
    /// Expected symbol/deviceset name, if matched by part type.
    pub deviceset: Option<String>,
    /// Expected value string, if checked.
    pub value: Option<String>,
    /// Optional entry pin number/name on this component.
    pub in_pin: Option<String>,
    /// Optional exit pin number/name on this component.
    pub out_pin: Option<String>,
}

/// Rule 2 (`series_chain`): verifies an ordered series path from `start_net` to `end_net`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SeriesChainRule {
    /// Unique rule identifier.
    pub id: String,
    /// Optional rule explanation.
    #[serde(default)]
    pub description: String,
    /// Starting net name.
    pub start_net: String,
    /// Ending net name.
    pub end_net: String,
    /// Ordered sequence of series components bridging `start_net` to `end_net`.
    pub steps: Vec<SeriesStep>,
}

/// Rule 3 (`no_connect`): verifies explicit NC marker and zero net connectivity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoConnectRule {
    /// Unique rule identifier.
    pub id: String,
    /// Optional rule explanation.
    #[serde(default)]
    pub description: String,
    /// Target component reference designator.
    pub refdes: String,
    /// List of pins that must be explicitly no-connect and unconnected.
    pub pins: Vec<String>,
    /// Whether an explicit KiCad NC marker is required on each pin (defaults to `true`).
    #[serde(default = "default_true")]
    pub require_explicit_marker: bool,
}

/// Forbidden pin-to-net or pin-to-pin connection specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForbiddenConnection {
    /// First component reference designator.
    pub refdes: String,
    /// First pin number/name.
    pub pin: String,
    /// Forbidden net name for `(refdes, pin)`, if checking net membership.
    pub net: Option<String>,
    /// Second component reference designator, if checking forbidden pin-to-pin short.
    pub other_refdes: Option<String>,
    /// Second pin number/name, if checking forbidden pin-to-pin short.
    pub other_pin: Option<String>,
}

/// Rule 4 (`forbidden`): rejects banned MPNs, devicesets, nets, or connections.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForbiddenRule {
    /// Unique rule identifier.
    pub id: String,
    /// Optional rule explanation.
    #[serde(default)]
    pub description: String,
    /// Forbidden manufacturer part numbers (case-insensitive substring or exact match).
    #[serde(default)]
    pub mpns: Vec<String>,
    /// Forbidden symbol/deviceset names.
    #[serde(default)]
    pub devicesets: Vec<String>,
    /// Forbidden net names.
    #[serde(default)]
    pub nets: Vec<String>,
    /// Forbidden pin-to-net or pin-to-pin connections.
    #[serde(default)]
    pub connections: Vec<ForbiddenConnection>,
}

/// Rule 5 (`net_rule`): checks fanout bounds, zero dangling nets, and required pull-up/pull-down.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NetRule {
    /// Unique rule identifier.
    pub id: String,
    /// Optional rule explanation.
    #[serde(default)]
    pub description: String,
    /// Specific net name to evaluate; omit with `all_nets = true` to sweep every net.
    pub net: Option<String>,
    /// Evaluate every net in the netlist (except `exclude_nets`).
    #[serde(default)]
    pub all_nets: bool,
    /// Net names excluded when `all_nets = true`.
    #[serde(default)]
    pub exclude_nets: Vec<String>,
    /// Minimum allowed connected pins on the net.
    pub min_fanout: Option<usize>,
    /// Maximum allowed connected pins on the net.
    pub max_fanout: Option<usize>,
    /// Reject any single-pin dangling net (fanout `< 2`).
    #[serde(default)]
    pub forbid_dangling: bool,
    /// Optional target rail requiring a pull resistor between `net` and this rail.
    pub required_pull_to_net: Option<String>,
    /// Optional expected resistance in ohms for `required_pull_to_net`.
    pub pull_resistor_ohms: Option<f64>,
    /// Optional tolerance percentage for `pull_resistor_ohms` (defaults to `5.0%`).
    pub pull_tolerance_pct: Option<f64>,
}

/// Rule 6 (`power_rail`): checks capacitance ceilings, bulk+HF decoupling, and non-floating power/control pins.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PowerRailRule {
    /// Unique rule identifier.
    pub id: String,
    /// Optional rule explanation.
    #[serde(default)]
    pub description: String,
    /// Target power rail net name.
    pub net: String,
    /// Reference ground net name (defaults to `"GND"`).
    #[serde(default = "default_ground_net")]
    pub ground_net: String,
    /// Maximum allowed total capacitance to `ground_net` in microfarads (for example `10.0` uF on VBUS).
    pub max_capacitance_uf: Option<f64>,
    /// Minimum required total capacitance to `ground_net` in microfarads.
    pub min_capacitance_uf: Option<f64>,
    /// Require at least one bulk capacitor (`>= bulk_min_uf`) and one HF bypass (`<= hf_max_uf`).
    #[serde(default)]
    pub require_local_bulk_and_hf: bool,
    /// Minimum capacitance in uF counted as a bulk capacitor (defaults to `1.0`).
    #[serde(default = "default_bulk_min_uf")]
    pub bulk_min_uf: f64,
    /// Maximum capacitance in uF counted as an HF bypass capacitor (defaults to `0.15`).
    #[serde(default = "default_hf_max_uf")]
    pub hf_max_uf: f64,
    /// Fail if any component power pin (`PowerIn`/`PowerOut`) is left unconnected.
    #[serde(default)]
    pub forbid_floating_power_pins: bool,
    /// Additional control/enable pins that must not be left floating.
    #[serde(default)]
    pub required_connected_pins: Vec<PinRef>,
}

/// Rule 7 (`two_terminal`): verifies a 2-terminal part bridges `net_a` and `net_b` with value validation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TwoTerminalRule {
    /// Unique rule identifier.
    pub id: String,
    /// Optional rule explanation.
    #[serde(default)]
    pub description: String,
    /// First net name.
    pub net_a: String,
    /// Second net name.
    pub net_b: String,
    /// Optional specific reference designator.
    pub refdes: Option<String>,
    /// Optional expected symbol/deviceset name.
    pub expected_deviceset: Option<String>,
    /// Optional expected display value string.
    pub expected_value: Option<String>,
    /// Optional expected resistance in ohms (checked within `5%`).
    pub expected_ohms: Option<f64>,
    /// Optional expected capacitance in microfarads (checked within `5%`).
    pub expected_capacitance_uf: Option<f64>,
    /// Minimum number of matching parts bridging `net_a` and `net_b` (defaults to `1`).
    pub min_count: Option<usize>,
    /// Optional maximum number of matching parts bridging `net_a` and `net_b`.
    pub max_count: Option<usize>,
}

/// Rule 8 (`voltage_divider`): verifies nominal and worst-case divider output inside `[min_v, max_v]`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VoltageDividerRule {
    /// Unique rule identifier.
    pub id: String,
    /// Optional rule explanation.
    #[serde(default)]
    pub description: String,
    /// Top supply rail net name.
    pub top_net: String,
    /// Divider output tap net name.
    pub tap_net: String,
    /// Bottom reference net name (defaults to `"GND"`).
    #[serde(default = "default_ground_net")]
    pub bottom_net: String,
    /// Nominal input voltage on `top_net` in volts.
    pub input_voltage_v: f64,
    /// Optional input voltage tolerance percentage (defaults to `0.0`).
    #[serde(default)]
    pub input_tolerance_pct: f64,
    /// Resistor tolerance percentage (defaults to `1.0`).
    #[serde(default = "default_tolerance_pct")]
    pub resistor_tolerance_pct: f64,
    /// Minimum allowed output voltage in volts (nominal and worst-case).
    pub min_v: f64,
    /// Maximum allowed output voltage in volts (nominal and worst-case).
    pub max_v: f64,
    /// Optional specific top resistor reference designator.
    pub top_refdes: Option<String>,
    /// Optional specific bottom resistor reference designator.
    pub bottom_refdes: Option<String>,
    /// Reject any capacitor connected to `tap_net` (for example `TPS2116 PR1`).
    #[serde(default)]
    pub forbid_cap_on_tap: bool,
}

/// Rule 9 (`diff_pair`): verifies unbroken P/N continuity through series ESD/mux/connectors and zero stubs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffPairRule {
    /// Unique rule identifier.
    pub id: String,
    /// Optional rule explanation.
    #[serde(default)]
    pub description: String,
    /// Source positive (`P` / `D+`) pin.
    pub source_pos: PinRef,
    /// Source negative (`N` / `D-`) pin.
    pub source_neg: PinRef,
    /// Target positive (`P` / `D+`) pin.
    pub target_pos: PinRef,
    /// Target negative (`N` / `D-`) pin.
    pub target_neg: PinRef,
    /// Optional ordered list of allowed series/ESD/mux reference designators along the pair.
    #[serde(default)]
    pub allowed_series_refdes: Vec<String>,
    /// Require zero single-ended stubs (strictly symmetric fanout with no stray unallowed branches).
    #[serde(default = "default_true")]
    pub forbid_single_ended_stubs: bool,
}

/// Source format for `firmware_pin_lock` rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FirmwareLockFormat {
    /// C preprocessor header (`#define <MACRO> <GPIO_NUM>`).
    CHeader,
    /// QMK `keyboard.json` (`matrix_pins`, `ws2812.pin`, `rgblight.pin`).
    QmkKeyboardJson,
}

/// Rule 10 (`firmware_pin_lock`): verifies 1:1 MCU pin parity against firmware C headers or QMK JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirmwarePinLockRule {
    /// Unique rule identifier.
    pub id: String,
    /// Optional rule explanation.
    #[serde(default)]
    pub description: String,
    /// Firmware source format (`c_header` or `qmk_keyboard_json`).
    pub format: FirmwareLockFormat,
    /// Inline firmware source text (preferred for hermetic tests).
    pub source_text: Option<String>,
    /// Relative path to firmware file resolved against caller's `base_dir`.
    pub source_path: Option<String>,
    /// Active C preprocessor macros used when evaluating `#ifdef`/`#ifndef`/`#if defined(...)` branches.
    #[serde(default)]
    pub defines: Vec<String>,
    /// Target MCU reference designator (for example `"U2"`).
    pub mcu_refdes: String,
    /// Prefix prepended to parsed GPIO integer to form MCU pin name (for example `"GPIO"` or `"GP"`).
    #[serde(default)]
    pub pin_prefix: String,
    /// Map of firmware macro/key name -> expected schematic net name.
    pub expected_macro_nets: BTreeMap<String, String>,
}

/// Rule 11 (`bom_consolidation`): verifies passive R/C/L SKU ceilings and 100% `OwO-Custom-Parts` purity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BomConsolidationRule {
    /// Unique rule identifier.
    pub id: String,
    /// Optional rule explanation.
    #[serde(default)]
    pub description: String,
    /// Maximum unique resistor SKUs allowed.
    pub max_resistor_skus: Option<usize>,
    /// Maximum unique capacitor SKUs allowed.
    pub max_capacitor_skus: Option<usize>,
    /// Maximum unique inductor SKUs allowed.
    pub max_inductor_skus: Option<usize>,
    /// Maximum combined unique passive R/C/L SKUs allowed.
    pub max_total_passive_skus: Option<usize>,
    /// Required custom library name for 100% library purity (defaults to `"OwO-Custom-Parts"`).
    #[serde(default = "default_required_library")]
    pub required_library: String,
    /// Optional allowlist of approved consolidated resistor devicesets.
    #[serde(default)]
    pub allowed_resistor_devicesets: Vec<String>,
    /// Optional allowlist of approved consolidated capacitor devicesets.
    #[serde(default)]
    pub allowed_capacitor_devicesets: Vec<String>,
    /// Optional allowlist of approved consolidated inductor devicesets.
    #[serde(default)]
    pub allowed_inductor_devicesets: Vec<String>,
}

/// Evaluation outcome of a single rule in `connectivity-tests.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleEvaluationResult {
    /// Rule identifier.
    pub id: String,
    /// Rule family kind name.
    pub kind: String,
    /// Rule description.
    pub description: String,
    /// True if all assertions in this rule passed.
    pub passed: bool,
    /// Summary message describing pass metrics or failure reason.
    pub message: String,
    /// Detailed per-check diagnostic lines.
    pub details: Vec<String>,
}

/// Structured, JSON-serializable report returned by the `connectivity-tests.toml` engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectivityReport {
    /// Target board name from the suite.
    pub board: String,
    /// True if every rule in the suite passed.
    pub passed: bool,
    /// Total rules evaluated.
    pub total_rules: usize,
    /// Number of rules that passed.
    pub passed_rules: usize,
    /// Number of rules that failed.
    pub failed_rules: usize,
    /// Per-rule evaluation results in suite order.
    pub results: Vec<RuleEvaluationResult>,
}

/// Passive component family classification shared across connectivity and linter checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PassiveKind {
    Resistor,
    Capacitor,
    Inductor,
}

/// Shared summary of unique passive R/C/L SKUs collected across a design or netlist (`RULE-027`).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PassiveSkuSummary {
    /// Unique resistor SKU keys.
    pub resistors: BTreeSet<String>,
    /// Unique capacitor SKU keys.
    pub capacitors: BTreeSet<String>,
    /// Unique inductor SKU keys.
    pub inductors: BTreeSet<String>,
}

impl PassiveSkuSummary {
    /// Returns the total count of unique passive R/C/L SKUs across all three families.
    #[must_use]
    pub fn total(&self) -> usize {
        self.resistors.len() + self.capacitors.len() + self.inductors.len()
    }
}

/// Shared capacitor collection between a power rail and ground (`RULE-027`).
#[derive(Debug, Default)]
pub(crate) struct RailCapacitorSummary {
    /// Successfully parsed `(refdes, capacitance_uf)` pairs.
    pub capacitors_uf: Vec<(String, f64)>,
    /// Reference designators and raw values of capacitors whose capacitance could not be parsed.
    pub unparseable: Vec<(String, String)>,
}

impl RailCapacitorSummary {
    /// Returns the total parsed capacitance in microfarads.
    #[must_use]
    pub(crate) fn total_uf(&self) -> f64 {
        self.capacitors_uf.iter().map(|(_, uf)| *uf).sum()
    }

    /// Returns `true` if at least one capacitor meets or exceeds `bulk_min_uf`.
    #[must_use]
    pub(crate) fn has_bulk(&self, bulk_min_uf: f64) -> bool {
        self.capacitors_uf
            .iter()
            .any(|(_, uf)| *uf + 1e-9 >= bulk_min_uf)
    }

    /// Returns `true` if at least one capacitor is at or below `hf_max_uf`.
    #[must_use]
    pub(crate) fn has_hf(&self, hf_max_uf: f64) -> bool {
        self.capacitors_uf
            .iter()
            .any(|(_, uf)| *uf <= hf_max_uf + 1e-9)
    }
}

/// Classifies a component as resistor, capacitor, or inductor based on symbol name or refdes prefix.
pub(crate) fn classify_passive(symbol_name: &str, refdes: &str) -> Option<PassiveKind> {
    let upper_sym = symbol_name.to_ascii_uppercase();
    if upper_sym.starts_with("RESISTOR_") || upper_sym.contains("_RESISTOR") {
        return Some(PassiveKind::Resistor);
    }
    if upper_sym.starts_with("CAPACITOR_") || upper_sym.contains("_CAPACITOR") {
        return Some(PassiveKind::Capacitor);
    }
    if upper_sym.starts_with("INDUCTOR_") || upper_sym.contains("_INDUCTOR") {
        return Some(PassiveKind::Inductor);
    }
    let mut chars = refdes.chars();
    let first = chars.next()?;
    let second = chars.next()?;
    if !second.is_ascii_digit() {
        return None;
    }
    match first {
        'R' => Some(PassiveKind::Resistor),
        'C' => Some(PassiveKind::Capacitor),
        'L' => Some(PassiveKind::Inductor),
        _ => None,
    }
}

/// Computes a canonical SKU identity string for a passive part using MPN when present, else `(symbol_name, value)`.
pub(crate) fn passive_sku_key(mpn: Option<&str>, symbol_name: &str, value: &str) -> String {
    if let Some(mpn_val) = mpn.filter(|s| !s.trim().is_empty()) {
        return mpn_val.trim().to_owned();
    }
    if symbol_name.is_empty() {
        value.trim().to_owned()
    } else if value.trim().is_empty() {
        symbol_name.to_owned()
    } else {
        format!("{symbol_name}:{}", value.trim())
    }
}

/// Collects unique non-DNP, in-BOM passive R/C/L SKU keys across an iterator of component tuples.
pub(crate) fn collect_passive_skus<'a>(
    items: impl Iterator<Item = (&'a str, &'a str, &'a str, Option<&'a str>, bool, bool)>,
) -> PassiveSkuSummary {
    let mut summary = PassiveSkuSummary::default();
    for (refdes, symbol_name, value, mpn, dnp, in_bom) in items {
        if dnp || !in_bom {
            continue;
        }
        let sku = passive_sku_key(mpn, symbol_name, value);
        match classify_passive(symbol_name, refdes) {
            Some(PassiveKind::Resistor) => {
                summary.resistors.insert(sku);
            }
            Some(PassiveKind::Capacitor) => {
                summary.capacitors.insert(sku);
            }
            Some(PassiveKind::Inductor) => {
                summary.inductors.insert(sku);
            }
            None => {}
        }
    }
    summary
}

/// Collects unique non-DNP, in-BOM passive R/C/L SKU keys from a parsed [`DesignIr`] (`RULE-027`).
#[must_use]
pub fn collect_design_passive_skus(design: &DesignIr) -> PassiveSkuSummary {
    collect_passive_skus(design.components.values().map(|comp| {
        (
            comp.refdes.as_str(),
            comp.symbol_name.as_str(),
            comp.value.as_str(),
            comp.mpn.as_deref(),
            comp.dnp,
            comp.in_bom,
        )
    }))
}

/// Extracts capacitance in microfarads from symbol name first, then display value.
pub(crate) fn parse_component_capacitance_uf(symbol_name: &str, value: &str) -> Option<f64> {
    parse_capacitance_uf(symbol_name).or_else(|| parse_capacitance_uf(value))
}

/// Extracts resistance in ohms from a `NetlistComponent` (checking symbol name first, then value).
fn component_resistance_ohms(comp: &NetlistComponent) -> Option<f64> {
    parse_resistance_ohms(&comp.symbol_name).or_else(|| parse_resistance_ohms(&comp.value))
}

/// Collects all non-DNP capacitors bridging `rail` and `ground` across distinct pins (`RULE-027`).
pub(crate) fn collect_rail_capacitors_from_design(
    design: &DesignIr,
    rail: &str,
    ground: &str,
) -> RailCapacitorSummary {
    let mut summary = RailCapacitorSummary::default();
    for (refdes, comp) in &design.components {
        if comp.dnp || classify_passive(&comp.symbol_name, refdes) != Some(PassiveKind::Capacitor) {
            continue;
        }
        let distinct_bridge = comp.pin_nets.iter().any(|(pa, net_a)| {
            net_a == rail
                && comp
                    .pin_nets
                    .iter()
                    .any(|(pb, net_b)| pb != pa && net_b == ground)
        });
        if !distinct_bridge {
            continue;
        }
        match parse_component_capacitance_uf(&comp.symbol_name, &comp.value) {
            Some(uf) => summary.capacitors_uf.push((refdes.clone(), uf)),
            None => summary
                .unparseable
                .push((refdes.clone(), comp.value.clone())),
        }
    }
    summary
}

/// Collects all non-DNP capacitors bridging `rail` and `ground` from a `NetlistSnapshot`.
fn collect_rail_capacitors_from_netlist(
    netlist: &NetlistSnapshot,
    rail: &str,
    ground: &str,
) -> RailCapacitorSummary {
    let mut summary = RailCapacitorSummary::default();
    for comp in components_bridging_nets(netlist, rail, ground) {
        if classify_passive(&comp.symbol_name, &comp.refdes) != Some(PassiveKind::Capacitor) {
            continue;
        }
        match parse_component_capacitance_uf(&comp.symbol_name, &comp.value) {
            Some(uf) => summary.capacitors_uf.push((comp.refdes.clone(), uf)),
            None => summary
                .unparseable
                .push((comp.refdes.clone(), comp.value.clone())),
        }
    }
    summary
}

/// Resolves a pin identifier (exact pin number, exact pin name, unique verbose `<PIN>_...` prefix,
/// or unique RP2040 `GP<n>` alias) to the canonical pin number.
fn resolve_canonical_pin_number(netlist: &NetlistSnapshot, refdes: &str, pin: &str) -> String {
    if pin.is_empty() {
        return String::new();
    }
    if netlist.pin_to_net.contains_key(&PinRef::new(refdes, pin)) {
        return pin.to_owned();
    }
    if let Some(comp) = netlist.components.get(refdes) {
        if comp.pin_names.contains_key(pin) || comp.no_connect_pins.contains(pin) {
            return pin.to_owned();
        }
        let exact_matches: Vec<&str> = comp
            .pin_names
            .iter()
            .filter_map(|(pin_num, pin_name)| (pin_name == pin).then_some(pin_num.as_str()))
            .collect();
        if exact_matches.len() == 1 {
            return exact_matches[0].to_owned();
        }
        let verbose_prefix = format!("{pin}_");
        let prefix_matches: Vec<&str> = comp
            .pin_names
            .iter()
            .filter_map(|(pin_num, pin_name)| {
                pin_name
                    .starts_with(&verbose_prefix)
                    .then_some(pin_num.as_str())
            })
            .collect();
        if prefix_matches.len() == 1 {
            return prefix_matches[0].to_owned();
        }
        // Map QMK RP2040 shorthand (`GP2`, `GP16`) to verbose OwO-Custom-Parts names (`GPIO2_...`, `GPIO16_...`).
        if let Some(gpio_num) = pin
            .strip_prefix("GP")
            .filter(|rest| !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()))
        {
            let gpio_exact = format!("GPIO{gpio_num}");
            let gpio_prefix = format!("GPIO{gpio_num}_");
            let gpio_matches: Vec<&str> = comp
                .pin_names
                .iter()
                .filter_map(|(pin_num, pin_name)| {
                    (pin_name == &gpio_exact || pin_name.starts_with(&gpio_prefix))
                        .then_some(pin_num.as_str())
                })
                .collect();
            if gpio_matches.len() == 1 {
                return gpio_matches[0].to_owned();
            }
        }
    }
    pin.to_owned()
}

/// Resolves the net name attached to `(refdes, pin)` by pin number or pin name.
fn resolve_pin_net<'a>(netlist: &'a NetlistSnapshot, refdes: &str, pin: &str) -> Option<&'a str> {
    let pin_num = resolve_canonical_pin_number(netlist, refdes, pin);
    netlist
        .pin_to_net
        .get(&PinRef::new(refdes, pin_num))
        .map(String::as_str)
}

/// Returns all `(pin_number, net_name)` pairs connected to `refdes` using ordered `BTreeMap` range scan.
fn component_pin_nets<'a>(netlist: &'a NetlistSnapshot, refdes: &str) -> Vec<(&'a str, &'a str)> {
    let start = PinRef::new(refdes, "");
    netlist
        .pin_to_net
        .range(start..)
        .take_while(|(pin_ref, _)| pin_ref.refdes == refdes)
        .map(|(pin_ref, net)| (pin_ref.pin.as_str(), net.as_str()))
        .collect()
}

/// Returns all non-DNP components bridging `net_a` and `net_b` across two distinct pins.
fn components_bridging_nets<'a>(
    netlist: &'a NetlistSnapshot,
    net_a: &str,
    net_b: &str,
) -> Vec<&'a NetlistComponent> {
    let mut matches = Vec::new();
    for (refdes, comp) in &netlist.components {
        if comp.dnp {
            continue;
        }
        let pins = component_pin_nets(netlist, refdes);
        let distinct_bridge = pins
            .iter()
            .any(|(pa, na)| *na == net_a && pins.iter().any(|(pb, nb)| pb != pa && *nb == net_b));
        if distinct_bridge {
            matches.push(comp);
        }
    }
    matches
}

/// Returns `true` if `actual` lies within `tol_pct` percent of `expected`.
fn within_pct(actual: f64, expected: f64, tol_pct: f64) -> bool {
    if expected.abs() < 1e-12 {
        return actual.abs() < 1e-6;
    }
    let delta = (actual - expected).abs();
    delta <= expected.abs() * (tol_pct / 100.0) + 1e-9
}

/// Parses a `connectivity-tests.toml` string into a typed `ConnectivityTestSuite`.
pub fn parse_connectivity_suite(toml_str: &str) -> CadCoreResult<ConnectivityTestSuite> {
    toml::from_str::<ConnectivityTestSuite>(toml_str).map_err(|err| {
        CadCoreError::ConnectivityParse {
            message: err.to_string(),
        }
    })
}

/// Evaluates a `ConnectivityTestSuite` against a `DesignIr`.
pub fn evaluate_connectivity_design(
    suite: &ConnectivityTestSuite,
    design: &DesignIr,
) -> CadCoreResult<ConnectivityReport> {
    let netlist = design.to_netlist_snapshot()?;
    evaluate_connectivity_with_base_dir(suite, &netlist, None)
}

/// Evaluates a `ConnectivityTestSuite` against a parsed `NetlistSnapshot`.
pub fn evaluate_connectivity_netlist(
    suite: &ConnectivityTestSuite,
    netlist: &NetlistSnapshot,
) -> CadCoreResult<ConnectivityReport> {
    evaluate_connectivity_with_base_dir(suite, netlist, None)
}

/// Evaluates a `ConnectivityTestSuite` against a `NetlistSnapshot` with an optional base directory for firmware files.
pub fn evaluate_connectivity_with_base_dir(
    suite: &ConnectivityTestSuite,
    netlist: &NetlistSnapshot,
    base_dir: Option<&Path>,
) -> CadCoreResult<ConnectivityReport> {
    let mut results = Vec::with_capacity(suite.rules.len());
    for rule in &suite.rules {
        let outcome = match rule {
            ConnectivityRule::PinAssert(r) => eval_pin_assert(r, netlist)?,
            ConnectivityRule::SeriesChain(r) => eval_series_chain(r, netlist)?,
            ConnectivityRule::NoConnect(r) => eval_no_connect(r, netlist),
            ConnectivityRule::Forbidden(r) => eval_forbidden(r, netlist),
            ConnectivityRule::NetRule(r) => eval_net_rule(r, netlist)?,
            ConnectivityRule::PowerRail(r) => eval_power_rail(r, netlist),
            ConnectivityRule::TwoTerminal(r) => eval_two_terminal(r, netlist),
            ConnectivityRule::VoltageDivider(r) => eval_voltage_divider(r, netlist)?,
            ConnectivityRule::DiffPair(r) => eval_diff_pair(r, netlist),
            ConnectivityRule::FirmwarePinLock(r) => eval_firmware_pin_lock(r, netlist, base_dir)?,
            ConnectivityRule::BomConsolidation(r) => eval_bom_consolidation(r, netlist),
        };
        results.push(outcome);
    }

    let total_rules = results.len();
    let passed_rules = results.iter().filter(|r| r.passed).count();
    let failed_rules = total_rules.saturating_sub(passed_rules);

    Ok(ConnectivityReport {
        board: suite.board.clone(),
        passed: failed_rules == 0,
        total_rules,
        passed_rules,
        failed_rules,
        results,
    })
}

/// Builds a standardized `RuleEvaluationResult` from accumulated failure diagnostics.
fn make_result(
    rule_id: &str,
    kind: &str,
    description: &str,
    details: Vec<String>,
    pass_summary: String,
    fail_summary: String,
) -> RuleEvaluationResult {
    let passed = details.is_empty();
    RuleEvaluationResult {
        id: rule_id.to_owned(),
        kind: kind.to_owned(),
        description: description.to_owned(),
        passed,
        message: if passed { pass_summary } else { fail_summary },
        details,
    }
}

/// Evaluates Rule 1 (`pin_assert`).
fn eval_pin_assert(
    rule: &PinAssertRule,
    netlist: &NetlistSnapshot,
) -> CadCoreResult<RuleEvaluationResult> {
    let mut failures = Vec::new();
    let has_direct = rule.refdes.is_some() && rule.pin.is_some();
    let has_same_net = !rule.same_net.is_empty();
    let has_assertion =
        rule.expected_net.is_some() || rule.forbidden_net.is_some() || rule.same_net.len() >= 2;
    if (!has_direct && !has_same_net) || !has_assertion {
        return Err(CadCoreError::InvalidConnectivityRule {
            rule_id: rule.id.clone(),
            message: "pin_assert requires (refdes, pin) with expected_net/forbidden_net, or >=2 same_net pins".to_owned(),
        });
    }

    if let (Some(refdes), Some(pin)) = (&rule.refdes, &rule.pin) {
        let actual = resolve_pin_net(netlist, refdes, pin);
        if let Some(expected) = &rule.expected_net
            && actual != Some(expected.as_str())
        {
            failures.push(format!(
                "{refdes}.{pin}: expected net '{expected}', got {actual:?}"
            ));
        }
        if let Some(forbidden) = &rule.forbidden_net
            && actual == Some(forbidden.as_str())
        {
            failures.push(format!(
                "{refdes}.{pin}: connected to forbidden net '{forbidden}'"
            ));
        }
    }

    if has_same_net {
        let mut anchor_net: Option<&str> = rule.expected_net.as_deref();
        for pin_ref in &rule.same_net {
            let Some(net) = resolve_pin_net(netlist, &pin_ref.refdes, &pin_ref.pin) else {
                failures.push(format!("{}.{}: unconnected", pin_ref.refdes, pin_ref.pin));
                continue;
            };
            if let Some(forbidden) = &rule.forbidden_net
                && net == forbidden
            {
                failures.push(format!(
                    "{}.{}: connected to forbidden net '{forbidden}'",
                    pin_ref.refdes, pin_ref.pin
                ));
            }
            if let Some(expected_anchor) = anchor_net {
                if net != expected_anchor {
                    failures.push(format!(
                        "{}.{}: expected shared net '{expected_anchor}', got '{net}'",
                        pin_ref.refdes, pin_ref.pin
                    ));
                }
            } else {
                anchor_net = Some(net);
            }
        }
    }

    Ok(make_result(
        &rule.id,
        "pin_assert",
        &rule.description,
        failures,
        "pin assertion satisfied".to_owned(),
        "pin assertion failed".to_owned(),
    ))
}

/// Returns `true` if `comp` matches the refdes/deviceset/value filters of a `series_chain` step.
fn step_matches_component(step: &SeriesStep, comp: &NetlistComponent) -> bool {
    if let Some(expected_ref) = &step.refdes
        && comp.refdes != *expected_ref
    {
        return false;
    }
    if let Some(expected_ds) = &step.deviceset
        && comp.symbol_name != *expected_ds
    {
        return false;
    }
    if let Some(expected_val) = &step.value
        && comp.value != *expected_val
    {
        return false;
    }
    !comp.dnp
}

/// Depth-first backtracking search verifying an ordered component chain from `current_net` to `end_net`.
fn search_series_chain(
    netlist: &NetlistSnapshot,
    current_net: &str,
    end_net: &str,
    steps: &[SeriesStep],
    used_components: &mut BTreeSet<String>,
) -> Option<Vec<String>> {
    let Some((first_step, rest)) = steps.split_first() else {
        return (current_net == end_net).then(Vec::new);
    };

    for (refdes, comp) in &netlist.components {
        if used_components.contains(refdes) || !step_matches_component(first_step, comp) {
            continue;
        }
        let pins = component_pin_nets(netlist, refdes);
        let in_pin_canonical = first_step
            .in_pin
            .as_deref()
            .map(|p| resolve_canonical_pin_number(netlist, refdes, p));
        let out_pin_canonical = first_step
            .out_pin
            .as_deref()
            .map(|p| resolve_canonical_pin_number(netlist, refdes, p));

        let has_entry = pins.iter().any(|(p, net)| {
            *net == current_net
                && in_pin_canonical
                    .as_deref()
                    .is_none_or(|expected| *p == expected)
        });
        if !has_entry {
            continue;
        }

        for &(exit_pin, next_net) in &pins {
            if next_net == current_net {
                continue;
            }
            if let Some(expected_out) = &out_pin_canonical
                && exit_pin != expected_out
            {
                continue;
            }
            // Block accidental intermediate transit through GND or power pins unless explicitly pinned or final target.
            if !rest.is_empty()
                && out_pin_canonical.is_none()
                && (next_net == "GND"
                    || matches!(
                        comp.pin_directions.get(exit_pin),
                        Some(PinDirection::PowerIn | PinDirection::PowerOut)
                    ))
            {
                continue;
            }

            used_components.insert(refdes.clone());
            if let Some(mut tail) =
                search_series_chain(netlist, next_net, end_net, rest, used_components)
            {
                let mut path = vec![format!("{refdes} ({current_net} -> {next_net})")];
                path.append(&mut tail);
                used_components.remove(refdes);
                return Some(path);
            }
            used_components.remove(refdes);
        }
    }

    None
}

/// Evaluates Rule 2 (`series_chain`).
fn eval_series_chain(
    rule: &SeriesChainRule,
    netlist: &NetlistSnapshot,
) -> CadCoreResult<RuleEvaluationResult> {
    if rule.steps.is_empty() {
        return Err(CadCoreError::InvalidConnectivityRule {
            rule_id: rule.id.clone(),
            message: "series_chain requires at least one step".to_owned(),
        });
    }
    let mut used = BTreeSet::new();
    match search_series_chain(
        netlist,
        &rule.start_net,
        &rule.end_net,
        &rule.steps,
        &mut used,
    ) {
        Some(path) => Ok(make_result(
            &rule.id,
            "series_chain",
            &rule.description,
            Vec::new(),
            format!("verified chain: {}", path.join(" -> ")),
            String::new(),
        )),
        None => Ok(make_result(
            &rule.id,
            "series_chain",
            &rule.description,
            vec![format!(
                "failed to traverse {} step(s) from '{}' to '{}'",
                rule.steps.len(),
                rule.start_net,
                rule.end_net
            )],
            String::new(),
            format!(
                "no valid series chain from '{}' to '{}' matching {} step(s)",
                rule.start_net,
                rule.end_net,
                rule.steps.len()
            ),
        )),
    }
}

/// Evaluates Rule 3 (`no_connect`).
fn eval_no_connect(rule: &NoConnectRule, netlist: &NetlistSnapshot) -> RuleEvaluationResult {
    let mut failures = Vec::new();
    let Some(comp) = netlist.components.get(&rule.refdes) else {
        failures.push(format!("component '{}' not found in netlist", rule.refdes));
        return make_result(
            &rule.id,
            "no_connect",
            &rule.description,
            failures,
            "no-connect pins verified".to_owned(),
            "no-connect rule failed".to_owned(),
        );
    };

    for pin in &rule.pins {
        let canonical = resolve_canonical_pin_number(netlist, &rule.refdes, pin);
        if let Some(net) = netlist
            .pin_to_net
            .get(&PinRef::new(rule.refdes.clone(), canonical.clone()))
        {
            failures.push(format!(
                "{}.{pin} (pin {canonical}) must be NC, but is wired to net '{net}'",
                rule.refdes
            ));
        }
        if rule.require_explicit_marker
            && !comp.no_connect_pins.contains(&canonical)
            && !comp.no_connect_pins.contains(pin)
        {
            failures.push(format!(
                "{}.{pin} (pin {canonical}) is missing an explicit KiCad no-connect marker",
                rule.refdes
            ));
        }
    }

    make_result(
        &rule.id,
        "no_connect",
        &rule.description,
        failures,
        format!(
            "all {} NC pin(s) on {} verified",
            rule.pins.len(),
            rule.refdes
        ),
        format!("no-connect violation on {}", rule.refdes),
    )
}

/// Evaluates Rule 4 (`forbidden`).
fn eval_forbidden(rule: &ForbiddenRule, netlist: &NetlistSnapshot) -> RuleEvaluationResult {
    let mut failures = Vec::new();

    for (refdes, comp) in &netlist.components {
        for banned_mpn in &rule.mpns {
            let needle = banned_mpn.to_ascii_lowercase();
            let hit_mpn = comp
                .mpn
                .as_deref()
                .is_some_and(|mpn| mpn.to_ascii_lowercase().contains(&needle));
            let hit_val = comp.value.to_ascii_lowercase().contains(&needle);
            if hit_mpn || hit_val {
                failures.push(format!(
                    "{refdes} uses forbidden MPN '{banned_mpn}' (value='{}', mpn={:?})",
                    comp.value, comp.mpn
                ));
            }
        }
        for banned_ds in &rule.devicesets {
            if comp.symbol_name == *banned_ds {
                failures.push(format!("{refdes} uses forbidden deviceset '{banned_ds}'"));
            }
        }
    }

    for banned_net in &rule.nets {
        if netlist.nets.contains_key(banned_net) {
            failures.push(format!("forbidden net '{banned_net}' exists in netlist"));
        }
    }

    for conn in &rule.connections {
        let net_a = resolve_pin_net(netlist, &conn.refdes, &conn.pin);
        if let Some(banned_net) = &conn.net
            && net_a == Some(banned_net.as_str())
        {
            failures.push(format!(
                "forbidden connection: {}.{} is wired to '{banned_net}'",
                conn.refdes, conn.pin
            ));
        }
        if let (Some(other_ref), Some(other_pin)) = (&conn.other_refdes, &conn.other_pin) {
            let net_b = resolve_pin_net(netlist, other_ref, other_pin);
            if let (Some(a), Some(b)) = (net_a, net_b)
                && a == b
            {
                failures.push(format!(
                    "forbidden short: {}.{} and {other_ref}.{other_pin} share net '{a}'",
                    conn.refdes, conn.pin
                ));
            }
        }
    }

    make_result(
        &rule.id,
        "forbidden",
        &rule.description,
        failures,
        "zero forbidden MPNs, devicesets, nets, or connections detected".to_owned(),
        "forbidden item detected".to_owned(),
    )
}

/// Evaluates Rule 5 (`net_rule`).
fn eval_net_rule(rule: &NetRule, netlist: &NetlistSnapshot) -> CadCoreResult<RuleEvaluationResult> {
    let excluded: BTreeSet<&str> = rule.exclude_nets.iter().map(String::as_str).collect();
    let target_nets: Vec<String> = if rule.all_nets {
        netlist
            .nets
            .keys()
            .filter(|name| !excluded.contains(name.as_str()))
            .cloned()
            .collect()
    } else if let Some(net) = &rule.net {
        vec![net.clone()]
    } else {
        return Err(CadCoreError::InvalidConnectivityRule {
            rule_id: rule.id.clone(),
            message: "net_rule requires either 'net' or 'all_nets = true'".to_owned(),
        });
    };

    let mut failures = Vec::new();
    for net_name in &target_nets {
        let fanout = netlist.nets.get(net_name).map_or(0, BTreeSet::len);
        if rule.forbid_dangling && fanout < 2 {
            failures.push(format!(
                "net '{net_name}' is dangling (fanout={fanout}, expected >= 2)"
            ));
        }
        if let Some(min_f) = rule.min_fanout
            && fanout < min_f
        {
            failures.push(format!(
                "net '{net_name}' fanout {fanout} is below min_fanout {min_f}"
            ));
        }
        if let Some(max_f) = rule.max_fanout
            && fanout > max_f
        {
            failures.push(format!(
                "net '{net_name}' fanout {fanout} exceeds max_fanout {max_f}"
            ));
        }
        if let Some(pull_rail) = &rule.required_pull_to_net {
            let tol = rule.pull_tolerance_pct.unwrap_or(5.0);
            let bridges = components_bridging_nets(netlist, net_name, pull_rail);
            let matching_resistor = bridges.iter().any(|comp| {
                if classify_passive(&comp.symbol_name, &comp.refdes) != Some(PassiveKind::Resistor)
                {
                    return false;
                }
                match rule.pull_resistor_ohms {
                    Some(expected_ohms) => component_resistance_ohms(comp)
                        .is_some_and(|actual| within_pct(actual, expected_ohms, tol)),
                    None => true,
                }
            });
            if !matching_resistor {
                failures.push(format!(
                    "net '{net_name}' is missing required pull resistor to '{pull_rail}' (expected_ohms={:?})",
                    rule.pull_resistor_ohms
                ));
            }
        }
    }

    Ok(make_result(
        &rule.id,
        "net_rule",
        &rule.description,
        failures,
        format!("evaluated {} net(s) cleanly", target_nets.len()),
        "net rule violation".to_owned(),
    ))
}

/// Evaluates Rule 6 (`power_rail`).
fn eval_power_rail(rule: &PowerRailRule, netlist: &NetlistSnapshot) -> RuleEvaluationResult {
    let mut failures = Vec::new();
    if !netlist.nets.contains_key(&rule.net) {
        failures.push(format!(
            "power rail '{}' does not exist in netlist",
            rule.net
        ));
    }

    let caps = collect_rail_capacitors_from_netlist(netlist, &rule.net, &rule.ground_net);
    for (refdes, val) in &caps.unparseable {
        failures.push(format!(
            "capacitor '{refdes}' on rail '{}' has unparseable capacitance value '{val}'",
            rule.net
        ));
    }

    let total_uf = caps.total_uf();
    if let Some(max_uf) = rule.max_capacitance_uf
        && total_uf > max_uf + 1e-6
    {
        failures.push(format!(
            "rail '{}' total capacitance {:.3} uF exceeds ceiling {:.3} uF",
            rule.net, total_uf, max_uf
        ));
    }
    if let Some(min_uf) = rule.min_capacitance_uf
        && total_uf + 1e-6 < min_uf
    {
        failures.push(format!(
            "rail '{}' total capacitance {:.3} uF is below minimum {:.3} uF",
            rule.net, total_uf, min_uf
        ));
    }
    if rule.require_local_bulk_and_hf {
        if !caps.has_bulk(rule.bulk_min_uf) {
            failures.push(format!(
                "rail '{}' lacks local bulk decoupling capacitor (>= {:.2} uF) to '{}'",
                rule.net, rule.bulk_min_uf, rule.ground_net
            ));
        }
        if !caps.has_hf(rule.hf_max_uf) {
            failures.push(format!(
                "rail '{}' lacks local HF bypass capacitor (<= {:.3} uF) to '{}'",
                rule.net, rule.hf_max_uf, rule.ground_net
            ));
        }
    }

    if rule.forbid_floating_power_pins {
        for (refdes, comp) in &netlist.components {
            if comp.dnp {
                continue;
            }
            for (pin_num, &dir) in &comp.pin_directions {
                if matches!(dir, PinDirection::PowerIn | PinDirection::PowerOut)
                    && resolve_pin_net(netlist, refdes, pin_num).is_none()
                {
                    failures.push(format!(
                        "power pin {refdes}.{pin_num} ({dir:?}) is floating/unconnected"
                    ));
                }
            }
        }
    }

    for pin_ref in &rule.required_connected_pins {
        if resolve_pin_net(netlist, &pin_ref.refdes, &pin_ref.pin).is_none() {
            failures.push(format!(
                "required control/power pin {}.{} is floating/unconnected",
                pin_ref.refdes, pin_ref.pin
            ));
        }
    }

    make_result(
        &rule.id,
        "power_rail",
        &rule.description,
        failures,
        format!(
            "rail '{}' verified: {:.3} uF across {} cap(s)",
            rule.net,
            total_uf,
            caps.capacitors_uf.len()
        ),
        format!("power rail '{}' violation ({total_uf:.3} uF)", rule.net),
    )
}

/// Evaluates Rule 7 (`two_terminal`).
fn eval_two_terminal(rule: &TwoTerminalRule, netlist: &NetlistSnapshot) -> RuleEvaluationResult {
    let bridges = components_bridging_nets(netlist, &rule.net_a, &rule.net_b);
    let matched: Vec<&NetlistComponent> = bridges
        .into_iter()
        .filter(|comp| {
            let pin_count = comp
                .pin_names
                .len()
                .max(component_pin_nets(netlist, &comp.refdes).len());
            if pin_count != 2 {
                return false;
            }
            if let Some(refdes) = &rule.refdes
                && comp.refdes != *refdes
            {
                return false;
            }
            if let Some(ds) = &rule.expected_deviceset
                && comp.symbol_name != *ds
            {
                return false;
            }
            if let Some(val) = &rule.expected_value
                && comp.value != *val
            {
                return false;
            }
            if let Some(ohms) = rule.expected_ohms
                && !component_resistance_ohms(comp).is_some_and(|v| within_pct(v, ohms, 5.0))
            {
                return false;
            }
            if let Some(uf) = rule.expected_capacitance_uf
                && !parse_component_capacitance_uf(&comp.symbol_name, &comp.value)
                    .is_some_and(|v| within_pct(v, uf, 5.0))
            {
                return false;
            }
            true
        })
        .collect();

    let min_count = rule.min_count.unwrap_or(1);
    let mut failures = Vec::new();
    if matched.len() < min_count {
        failures.push(format!(
            "expected >= {min_count} matching two-terminal part(s) between '{}' and '{}', found {}",
            rule.net_a,
            rule.net_b,
            matched.len()
        ));
    }
    if let Some(max_count) = rule.max_count
        && matched.len() > max_count
    {
        failures.push(format!(
            "expected <= {max_count} matching two-terminal part(s) between '{}' and '{}', found {}",
            rule.net_a,
            rule.net_b,
            matched.len()
        ));
    }

    make_result(
        &rule.id,
        "two_terminal",
        &rule.description,
        failures,
        format!(
            "found {} matching two-terminal part(s) bridging '{}' and '{}'",
            matched.len(),
            rule.net_a,
            rule.net_b
        ),
        "two-terminal bridge check failed".to_owned(),
    )
}

/// Finds all resistors bridging `net_a` and `net_b` matching an optional `refdes` filter.
fn find_divider_leg_resistors<'a>(
    netlist: &'a NetlistSnapshot,
    net_a: &str,
    net_b: &str,
    refdes_filter: Option<&str>,
) -> Vec<&'a NetlistComponent> {
    components_bridging_nets(netlist, net_a, net_b)
        .into_iter()
        .filter(|c| {
            classify_passive(&c.symbol_name, &c.refdes) == Some(PassiveKind::Resistor)
                && refdes_filter.is_none_or(|expected| c.refdes == expected)
        })
        .collect()
}

/// Combines one or more parallel resistors into their equivalent resistance in ohms (`0.0` if any is `0R`).
fn parallel_resistance_ohms(resistors: &[&NetlistComponent]) -> Result<f64, String> {
    let mut conductance_sum = 0.0;
    for comp in resistors {
        let Some(ohms) = component_resistance_ohms(comp) else {
            return Err(format!(
                "unable to parse resistance for '{}' (value='{}')",
                comp.refdes, comp.value
            ));
        };
        if ohms <= 1e-9 {
            return Ok(0.0);
        }
        conductance_sum += 1.0 / ohms;
    }
    if conductance_sum <= 0.0 || !conductance_sum.is_finite() {
        return Err("empty or invalid resistor leg".to_owned());
    }
    Ok(1.0 / conductance_sum)
}

/// Evaluates Rule 8 (`voltage_divider`).
fn eval_voltage_divider(
    rule: &VoltageDividerRule,
    netlist: &NetlistSnapshot,
) -> CadCoreResult<RuleEvaluationResult> {
    if !rule.input_voltage_v.is_finite()
        || !rule.min_v.is_finite()
        || !rule.max_v.is_finite()
        || !rule.resistor_tolerance_pct.is_finite()
        || !rule.input_tolerance_pct.is_finite()
        || rule.min_v > rule.max_v
        || rule.input_voltage_v <= 0.0
        || !(0.0..100.0).contains(&rule.resistor_tolerance_pct)
        || !(0.0..100.0).contains(&rule.input_tolerance_pct)
    {
        return Err(CadCoreError::InvalidConnectivityRule {
            rule_id: rule.id.clone(),
            message: "voltage_divider parameters must be finite with input_voltage_v > 0, min_v <= max_v, and 0 <= tolerance_pct < 100".to_owned(),
        });
    }

    let mut failures = Vec::new();
    let top_resistors = find_divider_leg_resistors(
        netlist,
        &rule.top_net,
        &rule.tap_net,
        rule.top_refdes.as_deref(),
    );
    let bot_resistors = find_divider_leg_resistors(
        netlist,
        &rule.tap_net,
        &rule.bottom_net,
        rule.bottom_refdes.as_deref(),
    );

    if top_resistors.is_empty() {
        failures.push(format!(
            "no top divider resistor found between '{}' and '{}'",
            rule.top_net, rule.tap_net
        ));
    }
    if bot_resistors.is_empty() {
        failures.push(format!(
            "no bottom divider resistor found between '{}' and '{}'",
            rule.tap_net, rule.bottom_net
        ));
    }

    let mut pass_msg = String::new();
    if !top_resistors.is_empty() && !bot_resistors.is_empty() {
        match (
            parallel_resistance_ohms(&top_resistors),
            parallel_resistance_ohms(&bot_resistors),
        ) {
            (Ok(r_top), Ok(r_bot)) if (r_top + r_bot) > 0.0 => {
                let r_tol = rule.resistor_tolerance_pct / 100.0;
                let v_tol = rule.input_tolerance_pct / 100.0;
                let v_nom = rule.input_voltage_v * r_bot / (r_top + r_bot);
                let v_in_min = rule.input_voltage_v * (1.0 - v_tol);
                let v_in_max = rule.input_voltage_v * (1.0 + v_tol);
                let v_min = v_in_min * (r_bot * (1.0 - r_tol))
                    / (r_top * (1.0 + r_tol) + r_bot * (1.0 - r_tol));
                let v_max = v_in_max * (r_bot * (1.0 + r_tol))
                    / (r_top * (1.0 - r_tol) + r_bot * (1.0 + r_tol));

                let top_names: Vec<&str> =
                    top_resistors.iter().map(|r| r.refdes.as_str()).collect();
                let bot_names: Vec<&str> =
                    bot_resistors.iter().map(|r| r.refdes.as_str()).collect();

                if !v_nom.is_finite()
                    || !v_min.is_finite()
                    || !v_max.is_finite()
                    || v_min < rule.min_v - 1e-6
                    || v_max > rule.max_v + 1e-6
                {
                    failures.push(format!(
                        "divider [{}]/[{}] on '{}' produces V_nom={v_nom:.3}V (worst-case [{v_min:.3}V, {v_max:.3}V]), outside [{:.3}V, {:.3}V]",
                        top_names.join("||"),
                        bot_names.join("||"),
                        rule.tap_net,
                        rule.min_v,
                        rule.max_v
                    ));
                } else {
                    pass_msg = format!(
                        "divider [{}]/[{}] verified: V_nom={v_nom:.3}V, worst-case=[{v_min:.3}V, {v_max:.3}V] within [{:.3}V, {:.3}V]",
                        top_names.join("||"),
                        bot_names.join("||"),
                        rule.min_v,
                        rule.max_v
                    );
                }
            }
            (Err(err), _) | (_, Err(err)) => failures.push(err),
            _ => failures.push("divider total resistance is zero".to_owned()),
        }
    }

    if rule.forbid_cap_on_tap
        && let Some(tap_pins) = netlist.nets.get(&rule.tap_net)
    {
        for pin_ref in tap_pins {
            if let Some(comp) = netlist.components.get(&pin_ref.refdes)
                && !comp.dnp
                && classify_passive(&comp.symbol_name, &comp.refdes) == Some(PassiveKind::Capacitor)
            {
                failures.push(format!(
                    "forbidden capacitor '{}' attached to divider tap net '{}'",
                    comp.refdes, rule.tap_net
                ));
            }
        }
    }

    Ok(make_result(
        &rule.id,
        "voltage_divider",
        &rule.description,
        failures,
        pass_msg,
        format!("voltage divider '{}' failed", rule.tap_net),
    ))
}

/// Traced differential pair leg recording both visited nets and exact series pins traversed.
struct TracedLeg {
    nets: Vec<String>,
    traversed_pins: BTreeSet<PinRef>,
}

/// Finds a simple net path from `start_net` to `target_net` stepping only through populated `allowed_series` components.
fn trace_diff_leg(
    netlist: &NetlistSnapshot,
    start_net: &str,
    target_net: &str,
    allowed_series: &BTreeSet<&str>,
    avoid_nets: &BTreeSet<&str>,
) -> Option<TracedLeg> {
    if start_net == target_net {
        return Some(TracedLeg {
            nets: vec![start_net.to_owned()],
            traversed_pins: BTreeSet::new(),
        });
    }
    let mut visited_nets: BTreeSet<String> = BTreeSet::new();
    let mut used_parts: BTreeSet<String> = BTreeSet::new();
    visited_nets.insert(start_net.to_owned());

    fn dfs(
        netlist: &NetlistSnapshot,
        current_net: &str,
        target_net: &str,
        allowed_series: &BTreeSet<&str>,
        avoid_nets: &BTreeSet<&str>,
        visited_nets: &mut BTreeSet<String>,
        used_parts: &mut BTreeSet<String>,
    ) -> Option<TracedLeg> {
        if current_net == target_net {
            return Some(TracedLeg {
                nets: vec![current_net.to_owned()],
                traversed_pins: BTreeSet::new(),
            });
        }
        let pins_on_net = netlist.nets.get(current_net)?;
        for pin_ref in pins_on_net {
            if !allowed_series.contains(pin_ref.refdes.as_str())
                || used_parts.contains(&pin_ref.refdes)
            {
                continue;
            }
            let comp = netlist.components.get(&pin_ref.refdes)?;
            if comp.dnp {
                continue;
            }
            let comp_pins = component_pin_nets(netlist, &pin_ref.refdes);
            for &(other_pin, next_net) in &comp_pins {
                if other_pin == pin_ref.pin
                    || next_net == current_net
                    || avoid_nets.contains(next_net)
                    || visited_nets.contains(next_net)
                {
                    continue;
                }
                if matches!(
                    comp.pin_directions.get(other_pin),
                    Some(PinDirection::PowerIn | PinDirection::PowerOut)
                ) {
                    continue;
                }
                used_parts.insert(pin_ref.refdes.clone());
                visited_nets.insert(next_net.to_owned());
                if let Some(mut rest) = dfs(
                    netlist,
                    next_net,
                    target_net,
                    allowed_series,
                    avoid_nets,
                    visited_nets,
                    used_parts,
                ) {
                    let mut nets = vec![current_net.to_owned()];
                    nets.append(&mut rest.nets);
                    rest.traversed_pins.insert(pin_ref.clone());
                    rest.traversed_pins
                        .insert(PinRef::new(pin_ref.refdes.clone(), other_pin));
                    return Some(TracedLeg {
                        nets,
                        traversed_pins: rest.traversed_pins,
                    });
                }
                visited_nets.remove(next_net);
                used_parts.remove(&pin_ref.refdes);
            }
        }
        None
    }

    dfs(
        netlist,
        start_net,
        target_net,
        allowed_series,
        avoid_nets,
        &mut visited_nets,
        &mut used_parts,
    )
}

/// Evaluates Rule 9 (`diff_pair`).
fn eval_diff_pair(rule: &DiffPairRule, netlist: &NetlistSnapshot) -> RuleEvaluationResult {
    let mut failures = Vec::new();
    let s_pos_pin =
        resolve_canonical_pin_number(netlist, &rule.source_pos.refdes, &rule.source_pos.pin);
    let s_neg_pin =
        resolve_canonical_pin_number(netlist, &rule.source_neg.refdes, &rule.source_neg.pin);
    let t_pos_pin =
        resolve_canonical_pin_number(netlist, &rule.target_pos.refdes, &rule.target_pos.pin);
    let t_neg_pin =
        resolve_canonical_pin_number(netlist, &rule.target_neg.refdes, &rule.target_neg.pin);

    let s_pos = resolve_pin_net(netlist, &rule.source_pos.refdes, &s_pos_pin);
    let s_neg = resolve_pin_net(netlist, &rule.source_neg.refdes, &s_neg_pin);
    let t_pos = resolve_pin_net(netlist, &rule.target_pos.refdes, &t_pos_pin);
    let t_neg = resolve_pin_net(netlist, &rule.target_neg.refdes, &t_neg_pin);

    let (Some(s_pos), Some(s_neg), Some(t_pos), Some(t_neg)) = (s_pos, s_neg, t_pos, t_neg) else {
        failures.push(format!(
            "unconnected diff-pair endpoint(s): source=({s_pos:?}, {s_neg:?}), target=({t_pos:?}, {t_neg:?})"
        ));
        return make_result(
            &rule.id,
            "diff_pair",
            &rule.description,
            failures,
            String::new(),
            "differential pair endpoint unconnected".to_owned(),
        );
    };

    if s_pos == s_neg {
        failures.push(format!("source P and N are shorted on net '{s_pos}'"));
    }
    if t_pos == t_neg {
        failures.push(format!("target P and N are shorted on net '{t_pos}'"));
    }

    let allowed_series: BTreeSet<&str> = rule
        .allowed_series_refdes
        .iter()
        .map(String::as_str)
        .collect();
    let avoid_for_pos: BTreeSet<&str> = [s_neg, t_neg, "GND"].into_iter().collect();
    let avoid_for_neg: BTreeSet<&str> = [s_pos, t_pos, "GND"].into_iter().collect();

    let pos_leg = trace_diff_leg(netlist, s_pos, t_pos, &allowed_series, &avoid_for_pos);
    let neg_leg = trace_diff_leg(netlist, s_neg, t_neg, &allowed_series, &avoid_for_neg);

    if pos_leg.is_none() {
        failures.push(format!("broken P continuity from '{s_pos}' to '{t_pos}'"));
    }
    if neg_leg.is_none() {
        failures.push(format!("broken N continuity from '{s_neg}' to '{t_neg}'"));
    }

    if let (Some(p_leg), Some(n_leg)) = (pos_leg, neg_leg) {
        let p_set: BTreeSet<&str> = p_leg.nets.iter().map(String::as_str).collect();
        for n_net in &n_leg.nets {
            if p_set.contains(n_net.as_str()) {
                failures.push(format!("diff pair P and N collide on shared net '{n_net}'"));
            }
        }
        if p_leg.nets.len() != n_leg.nets.len() {
            failures.push(format!(
                "asymmetric series hop count: P has {} net(s) ({:?}), N has {} net(s) ({:?})",
                p_leg.nets.len(),
                p_leg.nets,
                n_leg.nets.len(),
                n_leg.nets
            ));
        }
        if rule.forbid_single_ended_stubs {
            let mut permitted_pos_pins = p_leg.traversed_pins;
            permitted_pos_pins.insert(PinRef::new(rule.source_pos.refdes.clone(), s_pos_pin));
            permitted_pos_pins.insert(PinRef::new(rule.target_pos.refdes.clone(), t_pos_pin));

            let mut permitted_neg_pins = n_leg.traversed_pins;
            permitted_neg_pins.insert(PinRef::new(rule.source_neg.refdes.clone(), s_neg_pin));
            permitted_neg_pins.insert(PinRef::new(rule.target_neg.refdes.clone(), t_neg_pin));

            for (leg_nets, permitted) in [
                (&p_leg.nets, &permitted_pos_pins),
                (&n_leg.nets, &permitted_neg_pins),
            ] {
                for leg_net in leg_nets {
                    if let Some(pins) = netlist.nets.get(leg_net) {
                        for pin_ref in pins {
                            if !permitted.contains(pin_ref) {
                                failures.push(format!(
                                    "single-ended stub detected on diff-pair net '{leg_net}': unexpected pin {}.{}",
                                    pin_ref.refdes, pin_ref.pin
                                ));
                            }
                        }
                    }
                }
            }
        }
    }

    make_result(
        &rule.id,
        "diff_pair",
        &rule.description,
        failures,
        format!("diff pair P ({s_pos} -> {t_pos}) / N ({s_neg} -> {t_neg}) verified"),
        "differential pair continuity or stub check failed".to_owned(),
    )
}

/// Strips single-line `//` and multi-line `/* ... */` C comments while preserving line breaks.
fn strip_c_comments(source: &str) -> String {
    let bytes = source.as_bytes();
    let mut out = String::with_capacity(source.len());
    let mut i = 0;
    let mut in_block = false;
    while i < bytes.len() {
        if in_block {
            if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                in_block = false;
                i += 2;
            } else {
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            in_block = true;
            out.push(' ');
            i += 2;
        } else if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else {
            let Some(ch) = source[i..].chars().next() else {
                break;
            };
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

/// Evaluates simple C preprocessor `#if`/`#ifdef`/`#ifndef` expressions against active `defines`.
fn eval_c_if_condition(cond: &str, defines: &BTreeSet<String>) -> bool {
    let trimmed = cond.trim();
    if trimmed == "0" {
        return false;
    }
    if trimmed == "1" {
        return true;
    }
    if let Some(rest) = trimmed.strip_prefix("!defined") {
        let sym = rest.trim().trim_matches(|c| c == '(' || c == ')').trim();
        return !defines.contains(sym);
    }
    if let Some(rest) = trimmed.strip_prefix("defined") {
        let sym = rest.trim().trim_matches(|c| c == '(' || c == ')').trim();
        return defines.contains(sym);
    }
    defines.contains(trimmed)
}

/// Parses `#define <MACRO> <VALUE>` definitions from a C header honoring `#if`/`#ifdef`/`#ifndef`/`#else`/`#endif`.
fn parse_c_header_macros(source: &str, active_defines: &[String]) -> BTreeMap<String, String> {
    let cleaned = strip_c_comments(source);
    let mut defines: BTreeSet<String> = active_defines.iter().cloned().collect();
    let mut macros = BTreeMap::new();
    // Each entry tracks `(parent_active, branch_active, any_branch_taken)`.
    let mut cond_stack: Vec<(bool, bool, bool)> = Vec::new();

    for raw_line in cleaned.lines() {
        let line = raw_line.trim();
        let is_active = cond_stack.last().is_none_or(|&(_, active, _)| active);

        if let Some(rest) = line.strip_prefix("#ifdef") {
            let sym = rest.split_whitespace().next().unwrap_or("");
            let taken = is_active && defines.contains(sym);
            cond_stack.push((is_active, taken, taken));
            continue;
        }
        if let Some(rest) = line.strip_prefix("#ifndef") {
            let sym = rest.split_whitespace().next().unwrap_or("");
            let taken = is_active && !defines.contains(sym);
            cond_stack.push((is_active, taken, taken));
            continue;
        }
        if let Some(rest) = line.strip_prefix("#if")
            && rest.starts_with(|c: char| c.is_whitespace() || c == '(')
        {
            let taken = is_active && eval_c_if_condition(rest, &defines);
            cond_stack.push((is_active, taken, taken));
            continue;
        }
        if let Some(rest) = line.strip_prefix("#elif") {
            if let Some(top) = cond_stack.last_mut() {
                let take = top.0 && !top.2 && eval_c_if_condition(rest, &defines);
                top.1 = take;
                top.2 = top.2 || take;
            }
            continue;
        }
        if line.starts_with("#else") {
            if let Some(top) = cond_stack.last_mut() {
                top.1 = top.0 && !top.2;
                top.2 = true;
            }
            continue;
        }
        if line.starts_with("#endif") {
            let _ = cond_stack.pop();
            continue;
        }

        if !is_active {
            continue;
        }
        let Some(rest) = line.strip_prefix("#define") else {
            continue;
        };
        let rest_trimmed = rest.trim();
        let Some((name, val_rhs)) = rest_trimmed.split_once(char::is_whitespace) else {
            if !rest_trimmed.is_empty() {
                defines.insert(rest_trimmed.to_owned());
            }
            continue;
        };
        defines.insert(name.to_owned());

        let mut val = val_rhs.trim();
        while let Some(inner) = val.strip_prefix('(').and_then(|s| s.strip_suffix(')')) {
            val = inner.trim();
        }
        let token = val
            .split_whitespace()
            .next()
            .unwrap_or("")
            .trim_end_matches(['u', 'U', 'l', 'L']);
        if let Some(hex_body) = token
            .strip_prefix("0x")
            .or_else(|| token.strip_prefix("0X"))
            && let Ok(parsed) = u64::from_str_radix(hex_body, 16)
        {
            macros.insert(name.to_owned(), parsed.to_string());
        } else if !token.is_empty() {
            macros.insert(name.to_owned(), token.to_owned());
        }
    }
    macros
}

/// Flattens a QMK `keyboard.json` object into dot/bracket key paths -> leaf string values.
fn flatten_json_pins(prefix: &str, value: &serde_json::Value, out: &mut BTreeMap<String, String>) {
    match value {
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                let next = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                flatten_json_pins(&next, v, out);
            }
        }
        serde_json::Value::Array(arr) => {
            for (idx, v) in arr.iter().enumerate() {
                let next = format!("{prefix}[{idx}]");
                flatten_json_pins(&next, v, out);
            }
        }
        serde_json::Value::String(s) => {
            out.insert(prefix.to_owned(), s.clone());
        }
        serde_json::Value::Number(n) => {
            out.insert(prefix.to_owned(), n.to_string());
        }
        _ => {}
    }
}

/// Safely reads a relative firmware source file inside `base_dir`, rejecting symlinks, traversal, and oversized files.
fn read_bounded_firmware_file(
    rule_id: &str,
    rel_path: &str,
    base_dir: Option<&Path>,
) -> CadCoreResult<String> {
    let rel = Path::new(rel_path);
    if rel.is_absolute()
        || rel.components().any(|c| {
            matches!(
                c,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
    {
        return Err(CadCoreError::InvalidConnectivityRule {
            rule_id: rule_id.to_owned(),
            message: format!(
                "firmware source_path '{rel_path}' must be a safe relative path without '..'"
            ),
        });
    }

    let root = match base_dir {
        Some(dir) => dir.to_path_buf(),
        None => std::env::current_dir().map_err(|source| CadCoreError::Io {
            context: "resolving current directory for firmware_pin_lock".to_owned(),
            source,
        })?,
    };
    let canonical_root = std::fs::canonicalize(&root).map_err(|source| CadCoreError::Io {
        context: format!("canonicalizing base directory '{}'", root.display()),
        source,
    })?;

    // Reject symlinks on every path component inside `base_dir` to prevent symlink escape.
    let mut walk = root;
    for comp in rel.components() {
        walk.push(comp);
        let meta = std::fs::symlink_metadata(&walk).map_err(|source| CadCoreError::Io {
            context: format!("inspecting firmware lock path '{}'", walk.display()),
            source,
        })?;
        if meta.file_type().is_symlink() {
            return Err(CadCoreError::InvalidConnectivityRule {
                rule_id: rule_id.to_owned(),
                message: format!(
                    "firmware source_path '{rel_path}' traverses or points to a symlink"
                ),
            });
        }
    }

    let canonical_file = std::fs::canonicalize(&walk).map_err(|source| CadCoreError::Io {
        context: format!("canonicalizing firmware lock file '{}'", walk.display()),
        source,
    })?;
    if !canonical_file.starts_with(&canonical_root) {
        return Err(CadCoreError::InvalidConnectivityRule {
            rule_id: rule_id.to_owned(),
            message: format!("firmware source_path '{rel_path}' resolves outside base directory"),
        });
    }

    let file = std::fs::File::open(&canonical_file).map_err(|source| CadCoreError::Io {
        context: format!("opening firmware lock file '{}'", canonical_file.display()),
        source,
    })?;
    let mut buf = Vec::new();
    let bytes_read = file
        .take(MAX_FIRMWARE_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|source| CadCoreError::Io {
            context: format!("reading firmware lock file '{}'", canonical_file.display()),
            source,
        })?;
    if bytes_read as u64 > MAX_FIRMWARE_FILE_BYTES {
        return Err(CadCoreError::InvalidConnectivityRule {
            rule_id: rule_id.to_owned(),
            message: format!(
                "firmware source_path '{rel_path}' exceeds {MAX_FIRMWARE_FILE_BYTES}-byte safety cap"
            ),
        });
    }

    String::from_utf8(buf).map_err(|err| CadCoreError::FirmwareParse {
        message: format!("firmware source_path '{rel_path}' is not valid UTF-8: {err}"),
    })
}

/// Evaluates Rule 10 (`firmware_pin_lock`).
fn eval_firmware_pin_lock(
    rule: &FirmwarePinLockRule,
    netlist: &NetlistSnapshot,
    base_dir: Option<&Path>,
) -> CadCoreResult<RuleEvaluationResult> {
    let source = if let Some(inline) = &rule.source_text {
        inline.clone()
    } else if let Some(rel_path) = &rule.source_path {
        read_bounded_firmware_file(&rule.id, rel_path, base_dir)?
    } else {
        return Err(CadCoreError::InvalidConnectivityRule {
            rule_id: rule.id.clone(),
            message: "firmware_pin_lock requires either 'source_text' or 'source_path'".to_owned(),
        });
    };

    let parsed_pins: BTreeMap<String, String> = match rule.format {
        FirmwareLockFormat::CHeader => parse_c_header_macros(&source, &rule.defines),
        FirmwareLockFormat::QmkKeyboardJson => {
            let val: serde_json::Value =
                serde_json::from_str(&source).map_err(|err| CadCoreError::FirmwareParse {
                    message: format!("invalid QMK keyboard.json: {err}"),
                })?;
            let mut flattened = BTreeMap::new();
            flatten_json_pins("", &val, &mut flattened);
            flattened
        }
    };

    let mut failures = Vec::new();
    for (macro_name, expected_net) in &rule.expected_macro_nets {
        let Some(raw_pin) = parsed_pins.get(macro_name) else {
            failures.push(format!(
                "firmware macro/key '{macro_name}' not found in firmware source"
            ));
            continue;
        };
        let pin_name = if !rule.pin_prefix.is_empty() && !raw_pin.starts_with(&rule.pin_prefix) {
            format!("{}{}", rule.pin_prefix, raw_pin)
        } else {
            raw_pin.clone()
        };
        let actual_net = resolve_pin_net(netlist, &rule.mcu_refdes, &pin_name);
        if actual_net != Some(expected_net.as_str()) {
            failures.push(format!(
                "firmware '{macro_name}' -> {}.{pin_name}: expected net '{expected_net}', got {actual_net:?}",
                rule.mcu_refdes
            ));
        }
    }

    Ok(make_result(
        &rule.id,
        "firmware_pin_lock",
        &rule.description,
        failures,
        format!(
            "verified {} firmware pin lock(s) on {}",
            rule.expected_macro_nets.len(),
            rule.mcu_refdes
        ),
        format!("firmware pin lock parity failed on {}", rule.mcu_refdes),
    ))
}

/// Evaluates Rule 11 (`bom_consolidation`).
fn eval_bom_consolidation(
    rule: &BomConsolidationRule,
    netlist: &NetlistSnapshot,
) -> RuleEvaluationResult {
    let mut failures = Vec::new();

    let allowed_r: BTreeSet<&str> = rule
        .allowed_resistor_devicesets
        .iter()
        .map(String::as_str)
        .collect();
    let allowed_c: BTreeSet<&str> = rule
        .allowed_capacitor_devicesets
        .iter()
        .map(String::as_str)
        .collect();
    let allowed_l: BTreeSet<&str> = rule
        .allowed_inductor_devicesets
        .iter()
        .map(String::as_str)
        .collect();

    for (refdes, comp) in &netlist.components {
        if comp.library != rule.required_library {
            failures.push(format!(
                "{refdes} uses foreign symbol library '{}' (expected '{}')",
                comp.library, rule.required_library
            ));
        }
        if !comp.footprint_name.is_empty() && comp.footprint_library != rule.required_library {
            failures.push(format!(
                "{refdes} uses foreign footprint library '{}' (expected '{}')",
                comp.footprint_library, rule.required_library
            ));
        }

        if comp.dnp || !comp.in_bom {
            continue;
        }
        match classify_passive(&comp.symbol_name, refdes) {
            Some(PassiveKind::Resistor)
                if !allowed_r.is_empty() && !allowed_r.contains(comp.symbol_name.as_str()) =>
            {
                failures.push(format!(
                    "{refdes} uses non-consolidated resistor '{}'",
                    comp.symbol_name
                ));
            }
            Some(PassiveKind::Capacitor)
                if !allowed_c.is_empty() && !allowed_c.contains(comp.symbol_name.as_str()) =>
            {
                failures.push(format!(
                    "{refdes} uses non-consolidated capacitor '{}'",
                    comp.symbol_name
                ));
            }
            Some(PassiveKind::Inductor)
                if !allowed_l.is_empty() && !allowed_l.contains(comp.symbol_name.as_str()) =>
            {
                failures.push(format!(
                    "{refdes} uses non-consolidated inductor '{}'",
                    comp.symbol_name
                ));
            }
            _ => {}
        }
    }

    let skus = collect_passive_skus(netlist.components.iter().map(|(refdes, comp)| {
        (
            refdes.as_str(),
            comp.symbol_name.as_str(),
            comp.value.as_str(),
            comp.mpn.as_deref(),
            comp.dnp,
            comp.in_bom,
        )
    }));

    let total_skus = skus.resistors.len() + skus.capacitors.len() + skus.inductors.len();
    for (label, count, ceiling) in [
        (
            "unique resistor",
            skus.resistors.len(),
            rule.max_resistor_skus,
        ),
        (
            "unique capacitor",
            skus.capacitors.len(),
            rule.max_capacitor_skus,
        ),
        (
            "unique inductor",
            skus.inductors.len(),
            rule.max_inductor_skus,
        ),
        (
            "total passive R/C/L",
            total_skus,
            rule.max_total_passive_skus,
        ),
    ] {
        if let Some(max_allowed) = ceiling
            && count > max_allowed
        {
            failures.push(format!(
                "{label} SKUs ({count}) exceed ceiling ({max_allowed})"
            ));
        }
    }

    make_result(
        &rule.id,
        "bom_consolidation",
        &rule.description,
        failures,
        format!(
            "BOM consolidation verified: {}R / {}C / {}L ({total_skus} total), 100% '{}'",
            skus.resistors.len(),
            skus.capacitors.len(),
            skus.inductors.len(),
            rule.required_library
        ),
        "BOM consolidation or custom library purity violation".to_owned(),
    )
}

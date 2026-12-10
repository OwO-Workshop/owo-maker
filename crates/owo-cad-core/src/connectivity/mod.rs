//! Declarative `connectivity-tests.toml` parser and 11-rule circuit-invariant verification engine.

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::{CadCoreError, CadCoreResult};
use crate::ir::{DesignIr, NetlistSnapshot, OWO_CUSTOM_LIBRARY_NAME, PinRef};

mod firmware_bom;
mod passives;
mod rules;

use firmware_bom::{eval_bom_consolidation, eval_firmware_pin_lock};
pub use passives::{PassiveSkuSummary, collect_design_passive_skus};
pub(crate) use passives::{collect_passive_skus, collect_rail_capacitors_from_design};
use rules::{
    eval_diff_pair, eval_forbidden, eval_net_rule, eval_no_connect, eval_pin_assert,
    eval_power_rail, eval_series_chain, eval_two_terminal, eval_voltage_divider,
};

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
pub(super) fn make_result(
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

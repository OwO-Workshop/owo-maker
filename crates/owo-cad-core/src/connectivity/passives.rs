//! Passive component classification, decoupling/BOM aggregation, and netlist pin helpers.

use std::collections::BTreeSet;

use crate::ir::{DesignIr, NetlistComponent, NetlistSnapshot, PinRef};
use crate::units::{parse_capacitance_uf, parse_resistance_ohms};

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
pub(super) fn component_resistance_ohms(comp: &NetlistComponent) -> Option<f64> {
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
pub(super) fn collect_rail_capacitors_from_netlist(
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
pub(super) fn resolve_canonical_pin_number(
    netlist: &NetlistSnapshot,
    refdes: &str,
    pin: &str,
) -> String {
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
pub(super) fn resolve_pin_net<'a>(
    netlist: &'a NetlistSnapshot,
    refdes: &str,
    pin: &str,
) -> Option<&'a str> {
    let pin_num = resolve_canonical_pin_number(netlist, refdes, pin);
    netlist
        .pin_to_net
        .get(&PinRef::new(refdes, pin_num))
        .map(String::as_str)
}

/// Returns all `(pin_number, net_name)` pairs connected to `refdes` using ordered `BTreeMap` range scan.
pub(super) fn component_pin_nets<'a>(
    netlist: &'a NetlistSnapshot,
    refdes: &str,
) -> Vec<(&'a str, &'a str)> {
    let start = PinRef::new(refdes, "");
    netlist
        .pin_to_net
        .range(start..)
        .take_while(|(pin_ref, _)| pin_ref.refdes == refdes)
        .map(|(pin_ref, net)| (pin_ref.pin.as_str(), net.as_str()))
        .collect()
}

/// Returns all non-DNP components bridging `net_a` and `net_b` across two distinct pins.
pub(super) fn components_bridging_nets<'a>(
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
pub(super) fn within_pct(actual: f64, expected: f64, tol_pct: f64) -> bool {
    if expected.abs() < 1e-12 {
        return actual.abs() < 1e-6;
    }
    let delta = (actual - expected).abs();
    delta <= expected.abs() * (tol_pct / 100.0) + 1e-9
}

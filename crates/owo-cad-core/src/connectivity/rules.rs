//! Evaluators for netlist pin, chain, rail, two-terminal, voltage divider, and diff-pair rules.

use std::collections::BTreeSet;

use crate::error::{CadCoreError, CadCoreResult};
use crate::ir::{NetlistComponent, NetlistSnapshot, PinDirection, PinRef};

use super::passives::{
    PassiveKind, classify_passive, collect_rail_capacitors_from_netlist, component_pin_nets,
    component_resistance_ohms, components_bridging_nets, parse_component_capacitance_uf,
    resolve_canonical_pin_number, resolve_pin_net, within_pct,
};
use super::{
    DiffPairRule, ForbiddenRule, NetRule, NoConnectRule, PinAssertRule, PowerRailRule,
    RuleEvaluationResult, SeriesChainRule, SeriesStep, TwoTerminalRule, VoltageDividerRule,
    make_result,
};

pub(super) fn eval_pin_assert(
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
pub(super) fn eval_series_chain(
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
pub(super) fn eval_no_connect(
    rule: &NoConnectRule,
    netlist: &NetlistSnapshot,
) -> RuleEvaluationResult {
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
pub(super) fn eval_forbidden(
    rule: &ForbiddenRule,
    netlist: &NetlistSnapshot,
) -> RuleEvaluationResult {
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
pub(super) fn eval_net_rule(
    rule: &NetRule,
    netlist: &NetlistSnapshot,
) -> CadCoreResult<RuleEvaluationResult> {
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
pub(super) fn eval_power_rail(
    rule: &PowerRailRule,
    netlist: &NetlistSnapshot,
) -> RuleEvaluationResult {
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
pub(super) fn eval_two_terminal(
    rule: &TwoTerminalRule,
    netlist: &NetlistSnapshot,
) -> RuleEvaluationResult {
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
pub(super) fn eval_voltage_divider(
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
pub(super) fn eval_diff_pair(
    rule: &DiffPairRule,
    netlist: &NetlistSnapshot,
) -> RuleEvaluationResult {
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

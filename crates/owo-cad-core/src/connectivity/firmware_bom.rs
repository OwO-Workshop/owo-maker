//! Firmware pin-lock (C header / JSON) and passive BOM consolidation rule evaluators.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Component, Path};

use crate::error::{CadCoreError, CadCoreResult};
use crate::ir::NetlistSnapshot;

use super::passives::{PassiveKind, classify_passive, collect_passive_skus, resolve_pin_net};
use super::{
    BomConsolidationRule, FirmwareLockFormat, FirmwarePinLockRule, RuleEvaluationResult,
    make_result,
};

/// Maximum firmware source file size (1 MiB) read by `firmware_pin_lock` to bound memory use.
const MAX_FIRMWARE_FILE_BYTES: u64 = 1_048_576;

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
pub(super) fn eval_firmware_pin_lock(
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
pub(super) fn eval_bom_consolidation(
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

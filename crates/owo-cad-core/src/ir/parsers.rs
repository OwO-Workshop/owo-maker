//! KiCad 10 S-expression parsers for schematics, PCBs, netlists, and library tables.

use std::collections::{BTreeMap, BTreeSet};

use crate::error::{CadCoreError, CadCoreResult};
use crate::sexpr::{Sexpr, parse_sexpr};
use crate::units::{PointMm, RectMm, point_to_segment_distance_mm};
use crate::uuid5::hierarchical_path;

use super::parsed::{
    collect_custom_properties, find_property, parse_at_xyz, parse_kicad_bool, parse_kicad_root,
    parse_xy_child,
};
use super::{
    BoardFinish, CopperLayer, CopperZone, KeepoutZone, LibraryTableEntry, NetlistComponent,
    NetlistSnapshot, PadDef, PadKind, PadShape, ParsedBoard, ParsedComponent, ParsedFootprint,
    ParsedSchematic, ParsedSheetRef, PinDirection, PinRef, SymbolDef, SymbolPinDef, TrackArc,
    TrackSegment, ViaDef, merge_parsed_component, split_lib_id, transform_schematic_pin_mirrored,
};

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

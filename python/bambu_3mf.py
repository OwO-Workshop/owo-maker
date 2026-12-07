#!/usr/bin/env python3
"""Zero-GUI Tier 1 + Tier 2 Bambu Lab .3mf plate packager (ADR-0014, ADR-0015).

Tier 1:
- Loads millimeter STEP solids via build123d (OpenCASCADE OCP), auto bed-drops every solid to
  min_z == 0.0 mm (<= 1e-4 mm tolerance), deterministically packs parts with 2D shelf packing,
  exports millimeter .3mf via pinned build123d.Mesher(Unit.MM) (lib3mf 2.5.0), and writes a
  paired multi-body .step Compound of the exact bed-placed solids.

Tier 2:
- Post-processes the .3mf archive with pure-Python zipfile + xml.etree.ElementTree to inject
  Bambu Studio Metadata/model_settings.config mapping each build item's object id to its part
  name and validated AMS extruder slot (1..4).
"""

from __future__ import annotations

from dataclasses import dataclass
import importlib.util
import math
import os
import pathlib
import tempfile
from typing import Any
import xml.etree.ElementTree as ET
import zipfile


def _load_shared_helpers() -> Any:
    """Load sibling `__init__.py` directly by file path without depending on sys.path order."""
    init_path = pathlib.Path(__file__).resolve().with_name("__init__.py")
    spec = importlib.util.spec_from_file_location("_owo_mcad_common", init_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Failed to load shared bridge helpers from {init_path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


_COMMON = _load_shared_helpers()
BambuPackagerError = _COMMON.BridgeProtocolError
JsonArgumentParser = _COMMON.JsonArgumentParser
sha256_file = _COMMON.sha256_file
reject_symlink_path = _COMMON.reject_symlink_path
validate_no_control_chars = _COMMON.validate_no_control_chars
run_json_cli = _COMMON.run_json_cli

#: Workspace root resolved from OWO_BOARD_WORKSPACE_ROOT or repo root (python/bambu_3mf.py).
REPO_ROOT = pathlib.Path(
    os.environ.get("OWO_BOARD_WORKSPACE_ROOT") or pathlib.Path(__file__).resolve().parents[1]
).resolve()
#: Named Bambu Lab build plate footprints in millimeters (width_x, depth_y).
BED_PRESETS_MM: dict[str, tuple[float, float]] = {
    "256x256": (256.0, 256.0),
    "180x180": (180.0, 180.0),
}
#: Minimum edge and inter-part spacing margin enforced on all build plates (mm).
MIN_MARGIN_MM = 4.0
#: Default edge and inter-part spacing margin (mm).
DEFAULT_MARGIN_MM = 4.0
#: Maximum permitted deviation from Z = 0.0 mm after auto bed-drop (mm).
BED_DROP_TOLERANCE_MM = 1e-4
#: Minimum valid Bambu Lab AMS extruder slot index.
MIN_AMS_EXTRUDER_SLOT = 1
#: Maximum valid Bambu Lab AMS extruder slot index.
MAX_AMS_EXTRUDER_SLOT = 4
#: Deterministic timestamp embedded in OpenCASCADE STEP exports.
DETERMINISTIC_STEP_TIMESTAMP = "2026-01-01T00:00:00"
#: Deterministic ZIP member modification timestamp for reproducible .3mf archives.
DETERMINISTIC_ZIP_DATE_TIME = (2026, 1, 1, 0, 0, 0)
#: 3MF Core XML namespace URI.
THREE_MF_CORE_NS = "http://schemas.microsoft.com/3dmanufacturing/core/2015/02"
#: Open Packaging Conventions Content Types XML namespace URI.
CONTENT_TYPES_NS = "http://schemas.openxmlformats.org/package/2006/content-types"
#: Default tessellation tolerances matching build123d Mesher millimeter print quality.
DEFAULT_LINEAR_DEFLECTION_MM = 0.01
DEFAULT_ANGULAR_DEFLECTION_RAD = 0.1
#: Allowed trailing `:key=value` metadata keys on `--part` CLI specifications.
ALLOWED_PART_META_KEYS = frozenset({"name", "part_number", "extruder"})
#: Built-in Gate 1 #22 bench dock test coupon plate parts (relative to REPO_ROOT).
GATE1_COUPON_SPEC: tuple[tuple[str, str, int], ...] = (
    (
        "hardware/mcad/owo-terminal/pcbway/06-dock-test-coupon/OWO-V3-COUPON-001.step",
        "OWO-V3-COUPON-001",
        1,
    ),
    (
        "hardware/mcad/owo-pad/pcbway/06-dock-test-coupon/OWO-PAD-COUPON-001.step",
        "OWO-PAD-COUPON-001",
        2,
    ),
)


class PlateOverflowError(BambuPackagerError):
    """Raised when deterministic 2D shelf packing cannot fit all parts inside the build plate."""

    def __init__(
        self,
        part_name: str,
        bed_width_mm: float,
        bed_depth_mm: float,
        margin_mm: float,
        reason: str,
    ) -> None:
        """Record which part overflowed and the bed/margin bounds that rejected placement."""
        details = {
            "part_name": part_name,
            "bed_width_mm": bed_width_mm,
            "bed_depth_mm": bed_depth_mm,
            "margin_mm": margin_mm,
            "reason": reason,
        }
        super().__init__(
            "PLATE_OVERFLOW",
            f"Part '{part_name}' overflows {bed_width_mm:.1f}x{bed_depth_mm:.1f} mm bed "
            f"(margin {margin_mm:.1f} mm): {reason}",
            details=details,
        )
        self.part_name = part_name
        self.bed_width_mm = bed_width_mm
        self.bed_depth_mm = bed_depth_mm
        self.margin_mm = margin_mm
        self.reason = reason


@dataclass(frozen=True)
class PlatePartSpec:
    """Validated specification for one STEP part placed on a Bambu Lab print plate."""

    step_path: pathlib.Path
    name: str
    part_number: str
    extruder: int = 1

    def __post_init__(self) -> None:
        """Validate part name, part number XML safety, and AMS extruder slot bounds (1..4)."""
        if not self.name.strip():
            raise BambuPackagerError("INVALID_PART", "Part name must be non-empty")
        validate_no_control_chars(self.name, "part.name")
        validate_no_control_chars(self.part_number, "part.part_number")
        if not (MIN_AMS_EXTRUDER_SLOT <= self.extruder <= MAX_AMS_EXTRUDER_SLOT):
            raise BambuPackagerError(
                "INVALID_EXTRUDER",
                f"AMS extruder slot for '{self.name}' must be in "
                f"{MIN_AMS_EXTRUDER_SLOT}..{MAX_AMS_EXTRUDER_SLOT}, got {self.extruder}",
            )


def pack_rectangles_2d(
    items: list[tuple[str, float, float]],
    bed_width_mm: float,
    bed_depth_mm: float,
    margin_mm: float = DEFAULT_MARGIN_MM,
) -> dict[str, tuple[float, float]]:
    """Deterministically shelf-pack `(name, width_mm, depth_mm)` rectangles inside a print bed.

    Guarantees at least `margin_mm` clearance to all four bed edges and between adjacent parts,
    centers the resulting packed cluster on the bed, and raises `PlateOverflowError` on overflow.
    """
    if not math.isfinite(margin_mm) or margin_mm < MIN_MARGIN_MM:
        raise BambuPackagerError(
            "INVALID_MARGIN",
            f"Plate margin must be finite and >= {MIN_MARGIN_MM:.1f} mm, got {margin_mm}",
        )
    if not math.isfinite(bed_width_mm) or not math.isfinite(bed_depth_mm):
        raise BambuPackagerError(
            "INVALID_ARGUMENTS",
            f"Bed dimensions must be finite, got {bed_width_mm} x {bed_depth_mm} mm",
        )
    if not items:
        raise BambuPackagerError("INVALID_ARGUMENTS", "At least one part is required to pack a plate")

    usable_width = bed_width_mm - 2.0 * margin_mm
    usable_depth = bed_depth_mm - 2.0 * margin_mm
    if usable_width <= 0.0 or usable_depth <= 0.0:
        raise PlateOverflowError(
            items[0][0],
            bed_width_mm,
            bed_depth_mm,
            margin_mm,
            "Usable bed area after margins is non-positive",
        )

    seen_names: set[str] = set()
    for name, width_mm, depth_mm in items:
        if name in seen_names:
            raise BambuPackagerError("DUPLICATE_PART_NAME", f"Duplicate part name on plate: {name!r}")
        seen_names.add(name)
        if not math.isfinite(width_mm) or not math.isfinite(depth_mm) or width_mm <= 0.0 or depth_mm <= 0.0:
            raise BambuPackagerError(
                "INVALID_PART",
                f"Part '{name}' has invalid footprint ({width_mm} x {depth_mm} mm)",
            )
        if width_mm > usable_width or depth_mm > usable_depth:
            raise PlateOverflowError(
                name,
                bed_width_mm,
                bed_depth_mm,
                margin_mm,
                f"Part footprint {width_mm:.2f}x{depth_mm:.2f} mm exceeds usable "
                f"{usable_width:.2f}x{usable_depth:.2f} mm",
            )

    ordered = sorted(items, key=lambda entry: (-entry[2], -entry[1], entry[0]))

    cursor_x = 0.0
    cursor_y = 0.0
    shelf_height = 0.0
    raw_positions: dict[str, tuple[float, float]] = {}
    used_width = 0.0
    used_depth = 0.0

    for name, width_mm, depth_mm in ordered:
        next_x = cursor_x + (margin_mm if cursor_x > 0.0 else 0.0)
        if next_x + width_mm > usable_width + 1e-9:
            cursor_x = 0.0
            cursor_y = cursor_y + shelf_height + margin_mm
            shelf_height = 0.0
            next_x = 0.0

        if cursor_y + depth_mm > usable_depth + 1e-9:
            raise PlateOverflowError(
                name,
                bed_width_mm,
                bed_depth_mm,
                margin_mm,
                f"Shelf overflow at Y={cursor_y + depth_mm:.2f} mm > usable {usable_depth:.2f} mm",
            )

        raw_positions[name] = (next_x, cursor_y)
        cursor_x = next_x + width_mm
        shelf_height = max(shelf_height, depth_mm)
        used_width = max(used_width, cursor_x)
        used_depth = max(used_depth, cursor_y + depth_mm)

    offset_x = 0.5 * (bed_width_mm - used_width)
    offset_y = 0.5 * (bed_depth_mm - used_depth)
    return {
        name: (round(pos_x + offset_x, 6), round(pos_y + offset_y, 6))
        for name, (pos_x, pos_y) in raw_positions.items()
    }


def _parse_part_argument(raw_arg: str) -> PlatePartSpec:
    """Parse `<step_path>[:name=<N>][:part_number=<P>][:extruder=<1..4>]` stripping only trailing tags."""
    remaining = raw_arg
    kv_pairs: dict[str, str] = {}
    while ":" in remaining:
        head, tail = remaining.rsplit(":", 1)
        if "=" not in tail:
            break
        key, val = tail.split("=", 1)
        if key not in ALLOWED_PART_META_KEYS or key in kv_pairs:
            break
        kv_pairs[key] = val
        remaining = head

    if not remaining.strip():
        raise BambuPackagerError("INVALID_ARGUMENTS", f"Missing STEP path in --part argument: {raw_arg!r}")

    step_path = pathlib.Path(remaining).resolve()
    default_name = step_path.stem
    name = kv_pairs.get("name", default_name)
    part_number = kv_pairs.get("part_number", name)
    raw_extruder = kv_pairs.get("extruder", "1")
    try:
        extruder = int(raw_extruder)
    except ValueError as exc:
        raise BambuPackagerError(
            "INVALID_EXTRUDER",
            f"Extruder value for '{name}' must be an integer 1..4, got {raw_extruder!r}",
        ) from exc
    return PlatePartSpec(step_path=step_path, name=name, part_number=part_number, extruder=extruder)


def _preset_parts(preset_name: str, repo_root: pathlib.Path = REPO_ROOT) -> list[PlatePartSpec]:
    """Resolve a built-in plate preset into validated `PlatePartSpec` entries."""
    if preset_name == "gate1-coupon-plate":
        return [
            PlatePartSpec(
                step_path=(repo_root / rel_path).resolve(),
                name=part_name,
                part_number=part_name,
                extruder=extruder,
            )
            for rel_path, part_name, extruder in GATE1_COUPON_SPEC
        ]
    raise BambuPackagerError("INVALID_PRESET", f"Unknown Bambu plate preset: {preset_name!r}")


def _build_bambu_model_settings_xml(
    plate_name: str,
    bound_objects: list[tuple[str, PlatePartSpec]],
) -> bytes:
    """Build Bambu Studio Metadata/model_settings.config XML mapping object IDs to names & AMS slots."""
    config_el = ET.Element("config")

    for object_id, spec in bound_objects:
        obj_el = ET.SubElement(config_el, "object", {"id": object_id})
        ET.SubElement(obj_el, "metadata", {"key": "name", "value": spec.name})
        ET.SubElement(obj_el, "metadata", {"key": "extruder", "value": str(spec.extruder)})
        part_el = ET.SubElement(obj_el, "part", {"id": object_id, "subtype": "normal_part"})
        ET.SubElement(part_el, "metadata", {"key": "name", "value": spec.name})
        ET.SubElement(part_el, "metadata", {"key": "extruder", "value": str(spec.extruder)})

    plate_el = ET.SubElement(config_el, "plate")
    ET.SubElement(plate_el, "metadata", {"key": "plater_id", "value": "1"})
    ET.SubElement(plate_el, "metadata", {"key": "plater_name", "value": plate_name})
    ET.SubElement(plate_el, "metadata", {"key": "locked", "value": "false"})
    for idx, (object_id, _spec) in enumerate(bound_objects, start=1):
        inst_el = ET.SubElement(plate_el, "model_instance")
        ET.SubElement(inst_el, "metadata", {"key": "object_id", "value": object_id})
        ET.SubElement(inst_el, "metadata", {"key": "instance_id", "value": "0"})
        ET.SubElement(inst_el, "metadata", {"key": "identify_id", "value": str(idx)})

    ET.indent(config_el, space="  ")
    return b'<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(config_el, encoding="utf-8") + b"\n"


def _ensure_config_content_type(content_types_bytes: bytes) -> bytes:
    """Ensure `[Content_Types].xml` declares the `.config` XML extension for Bambu Studio."""
    ET.register_namespace("", CONTENT_TYPES_NS)
    try:
        root = ET.fromstring(content_types_bytes)
    except ET.ParseError as exc:
        raise BambuPackagerError("INVALID_3MF", f"Malformed [Content_Types].xml: {exc}") from exc
    has_config = any(
        child.tag == f"{{{CONTENT_TYPES_NS}}}Default" and child.attrib.get("Extension") == "config"
        for child in root
    )
    if not has_config:
        ET.SubElement(
            root,
            f"{{{CONTENT_TYPES_NS}}}Default",
            {"Extension": "config", "ContentType": "application/xml"},
        )
    ET.indent(root, space="  ")
    return b'<?xml version="1.0" encoding="utf-8"?>\n' + ET.tostring(root, encoding="utf-8") + b"\n"


def _inject_bambu_metadata_into_3mf(
    raw_3mf_path: pathlib.Path,
    staged_3mf_path: pathlib.Path,
    plate_name: str,
    part_specs: list[PlatePartSpec],
) -> dict[str, str]:
    """Tier 2 pure-Python ZIP+XML post-processor injecting Bambu Metadata/model_settings.config.

    Writes the completed archive to `staged_3mf_path` and returns `{part_name: object_id}` after
    verifying a strict 1-to-1 binding between `3D/3dmodel.model` build items and `part_specs`.
    """
    spec_by_name: dict[str, PlatePartSpec] = {}
    for spec in part_specs:
        if spec.name in spec_by_name:
            raise BambuPackagerError("DUPLICATE_PART_NAME", f"Duplicate part name on plate: {spec.name!r}")
        spec_by_name[spec.name] = spec

    try:
        with zipfile.ZipFile(raw_3mf_path, "r") as zin:
            entries: dict[str, bytes] = {info.filename: zin.read(info.filename) for info in zin.infolist()}
    except zipfile.BadZipFile as exc:
        raise BambuPackagerError("INVALID_3MF", f"Tier 1 .3mf is not a valid ZIP archive: {exc}") from exc

    if "3D/3dmodel.model" not in entries:
        raise BambuPackagerError("INVALID_3MF", f"Tier 1 .3mf lacks 3D/3dmodel.model: {raw_3mf_path}")

    ns = {"m": THREE_MF_CORE_NS}
    try:
        model_root = ET.fromstring(entries["3D/3dmodel.model"])
    except ET.ParseError as exc:
        raise BambuPackagerError("INVALID_3MF", f"Malformed 3D/3dmodel.model XML: {exc}") from exc

    unit = model_root.attrib.get("unit")
    if unit != "millimeter":
        raise BambuPackagerError("INVALID_3MF", f"Expected 3MF unit='millimeter', got {unit!r}")

    objects_by_id: dict[str, ET.Element] = {
        obj.attrib["id"]: obj for obj in model_root.findall(".//m:resources/m:object", ns) if "id" in obj.attrib
    }
    build_item_ids: list[str] = [
        item.attrib["objectid"]
        for item in model_root.findall(".//m:build/m:item", ns)
        if "objectid" in item.attrib
    ]
    if len(build_item_ids) != len(part_specs):
        raise BambuPackagerError(
            "INVALID_3MF",
            f"3MF build item count ({len(build_item_ids)}) does not match part count ({len(part_specs)})",
        )

    bound_objects: list[tuple[str, PlatePartSpec]] = []
    object_id_by_name: dict[str, str] = {}
    for idx, object_id in enumerate(build_item_ids):
        obj_el = objects_by_id.get(object_id)
        if obj_el is None:
            raise BambuPackagerError("INVALID_3MF", f"3MF build item references missing object id {object_id!r}")
        obj_name = obj_el.attrib.get("name")
        matched_spec = spec_by_name[obj_name] if obj_name in spec_by_name else part_specs[idx]
        if matched_spec.name in object_id_by_name:
            raise BambuPackagerError(
                "INVALID_3MF",
                f"Duplicate 3MF object binding for part '{matched_spec.name}' (object id {object_id!r})",
            )
        bound_objects.append((object_id, matched_spec))
        object_id_by_name[matched_spec.name] = object_id

    if len(object_id_by_name) != len(part_specs):
        raise BambuPackagerError("INVALID_3MF", "Failed to bind every plate part to a unique 3MF object id")

    entries["Metadata/model_settings.config"] = _build_bambu_model_settings_xml(plate_name, bound_objects)
    if "[Content_Types].xml" in entries:
        entries["[Content_Types].xml"] = _ensure_config_content_type(entries["[Content_Types].xml"])

    with zipfile.ZipFile(staged_3mf_path, "w", compression=zipfile.ZIP_DEFLATED) as zout:
        for member_name in sorted(entries.keys()):
            zinfo = zipfile.ZipInfo(filename=member_name, date_time=DETERMINISTIC_ZIP_DATE_TIME)
            zinfo.compress_type = zipfile.ZIP_DEFLATED
            zout.writestr(zinfo, entries[member_name])

    return object_id_by_name


def _bake_translation(shape: Any, shift_x: float, shift_y: float, shift_z: float) -> Any:
    """Bake a 3D translation into B-Rep geometry vertices so Mesher writes exact world coordinates."""
    import build123d as b3d  # type: ignore[import-not-found]
    from OCP.BRepBuilderAPI import BRepBuilderAPI_Transform  # type: ignore[import-not-found]
    from OCP.gp import gp_Trsf, gp_Vec  # type: ignore[import-not-found]

    # build123d.Mesher ignores TopLoc_Location transforms on moved()/translate(); baking via
    # BRepBuilderAPI_Transform(..., copy=True) guarantees bed-dropped vertices in 3D/3dmodel.model.
    trsf = gp_Trsf()
    trsf.SetTranslation(gp_Vec(shift_x, shift_y, shift_z))
    transformed = BRepBuilderAPI_Transform(shape.wrapped, trsf, True).Shape()
    return b3d.Shape.cast(transformed)


def _import_valid_solid_step(step_path: pathlib.Path) -> Any:
    """Import a STEP file via OpenCASCADE, rejecting unreadable, empty, or degenerate geometry."""
    import build123d as b3d  # type: ignore[import-not-found]
    from OCP.IFSelect import IFSelect_RetDone  # type: ignore[import-not-found]
    from OCP.STEPCAFControl import STEPCAFControl_Reader  # type: ignore[import-not-found]

    if not step_path.is_file():
        raise BambuPackagerError("FILE_NOT_FOUND", f"Part STEP file does not exist: {step_path}")
    reader = STEPCAFControl_Reader()
    status = reader.ReadFile(str(step_path))
    if status != IFSelect_RetDone:
        raise BambuPackagerError("STEP_IMPORT_FAILED", f"OpenCASCADE rejected STEP '{step_path}' ({status})")
    try:
        shape = b3d.import_step(step_path)
    except Exception as exc:
        raise BambuPackagerError("STEP_IMPORT_FAILED", f"Failed to import STEP '{step_path}': {exc}") from exc
    if shape is None:
        raise BambuPackagerError("INVALID_STEP", f"STEP contains empty geometry: {step_path}")
    solids = list(shape.solids())
    if not solids or any(not bool(solid.is_valid) or abs(float(solid.volume)) <= 0.0 for solid in solids):
        raise BambuPackagerError("INVALID_STEP", f"STEP contains invalid or zero-volume solids: {step_path}")
    return shape


def build_bambu_plate(
    part_specs: list[PlatePartSpec],
    output_3mf: pathlib.Path,
    output_step: pathlib.Path | None = None,
    bed_width_mm: float = 256.0,
    bed_depth_mm: float = 256.0,
    margin_mm: float = DEFAULT_MARGIN_MM,
    plate_name: str = "OwO Plate",
    preset: str | None = None,
) -> dict[str, Any]:
    """Pack STEP solids onto a Bambu Lab plate and atomically write Tier 1+2 `.3mf` + paired `.step`."""
    import build123d as b3d  # type: ignore[import-not-found]

    if not part_specs:
        raise BambuPackagerError("INVALID_ARGUMENTS", "No parts provided for Bambu plate packaging")
    validate_no_control_chars(plate_name, "plate_name")

    reject_symlink_path(output_3mf, "output_3mf")
    if output_step is not None:
        reject_symlink_path(output_step, "output_step")
    resolved_3mf = output_3mf.resolve()
    resolved_step = (output_step if output_step is not None else resolved_3mf.with_suffix(".step")).resolve()
    if resolved_3mf == resolved_step:
        raise BambuPackagerError(
            "PATH_COLLISION",
            f"output_3mf and output_step must be distinct paths: {resolved_3mf}",
        )

    loaded_shapes: list[tuple[PlatePartSpec, Any, Any]] = []
    footprints: list[tuple[str, float, float]] = []
    for spec in part_specs:
        if spec.step_path.resolve() in (resolved_3mf, resolved_step):
            raise BambuPackagerError(
                "PATH_COLLISION",
                f"Output path collides with input STEP file: {spec.step_path}",
            )
        shape = _import_valid_solid_step(spec.step_path)
        bbox = shape.bounding_box()
        width_mm = float(bbox.max.X) - float(bbox.min.X)
        depth_mm = float(bbox.max.Y) - float(bbox.min.Y)
        height_mm = float(bbox.max.Z) - float(bbox.min.Z)
        if height_mm <= 0.0:
            raise BambuPackagerError("INVALID_STEP", f"Part '{spec.name}' has non-positive Z height: {height_mm}")
        loaded_shapes.append((spec, shape, bbox))
        footprints.append((spec.name, width_mm, depth_mm))

    placements = pack_rectangles_2d(
        footprints,
        bed_width_mm=bed_width_mm,
        bed_depth_mm=bed_depth_mm,
        margin_mm=margin_mm,
    )

    placed_entries: list[tuple[PlatePartSpec, Any, Any]] = []
    for spec, shape, bbox in loaded_shapes:
        target_min_x, target_min_y = placements[spec.name]
        shift_x = target_min_x - float(bbox.min.X)
        shift_y = target_min_y - float(bbox.min.Y)
        shift_z = -float(bbox.min.Z)
        placed_shape = _bake_translation(shape, shift_x, shift_y, shift_z)
        placed_shape.label = spec.name
        placed_bbox = placed_shape.bounding_box()
        if abs(float(placed_bbox.min.Z)) > BED_DROP_TOLERANCE_MM:
            raise BambuPackagerError(
                "BED_DROP_FAILED",
                f"Part '{spec.name}' failed bed-drop tolerance: min_z={placed_bbox.min.Z:.6f} mm",
            )
        placed_entries.append((spec, placed_shape, placed_bbox))

    resolved_3mf.parent.mkdir(parents=True, exist_ok=True)
    resolved_step.parent.mkdir(parents=True, exist_ok=True)

    raw_fd, raw_tmp_name = tempfile.mkstemp(prefix=".owo_raw_3mf_", suffix=".3mf", dir=str(resolved_3mf.parent))
    os.close(raw_fd)
    staged_3mf_fd, staged_3mf_name = tempfile.mkstemp(
        prefix=".owo_3mf_", suffix=".3mf", dir=str(resolved_3mf.parent)
    )
    os.close(staged_3mf_fd)
    staged_step_fd, staged_step_name = tempfile.mkstemp(
        prefix=".owo_step_", suffix=".step", dir=str(resolved_step.parent)
    )
    os.close(staged_step_fd)

    raw_3mf_path = pathlib.Path(raw_tmp_name)
    staged_3mf_path = pathlib.Path(staged_3mf_name)
    staged_step_path = pathlib.Path(staged_step_name)
    try:
        mesher = b3d.Mesher(unit=b3d.Unit.MM)
        for spec, placed_shape, _placed_bbox in placed_entries:
            mesher.add_shape(
                placed_shape,
                linear_deflection=DEFAULT_LINEAR_DEFLECTION_MM,
                angular_deflection=DEFAULT_ANGULAR_DEFLECTION_RAD,
                part_number=spec.part_number,
            )
        mesher.write(raw_3mf_path)

        object_id_by_name = _inject_bambu_metadata_into_3mf(
            raw_3mf_path=raw_3mf_path,
            staged_3mf_path=staged_3mf_path,
            plate_name=plate_name,
            part_specs=[entry[0] for entry in placed_entries],
        )

        plate_compound = b3d.Compound(
            label=plate_name,
            children=[entry[1] for entry in placed_entries],
        )
        if not b3d.export_step(plate_compound, staged_step_path, timestamp=DETERMINISTIC_STEP_TIMESTAMP):
            raise BambuPackagerError("STEP_EXPORT_FAILED", f"Failed to export paired STEP: {resolved_step}")

        os.replace(staged_3mf_path, resolved_3mf)
        os.replace(staged_step_path, resolved_step)
    finally:
        for temp_path in (raw_3mf_path, staged_3mf_path, staged_step_path):
            if temp_path.exists():
                temp_path.unlink()

    parts_report = []
    for spec, _placed_shape, placed_bbox in placed_entries:
        parts_report.append(
            {
                "name": spec.name,
                "part_number": spec.part_number,
                "source_step": str(spec.step_path),
                "object_id": object_id_by_name[spec.name],
                "extruder": spec.extruder,
                "min_z_mm": round(float(placed_bbox.min.Z), 6),
                "bbox_mm": {
                    "min": [
                        round(float(placed_bbox.min.X), 6),
                        round(float(placed_bbox.min.Y), 6),
                        round(float(placed_bbox.min.Z), 6),
                    ],
                    "max": [
                        round(float(placed_bbox.max.X), 6),
                        round(float(placed_bbox.max.Y), 6),
                        round(float(placed_bbox.max.Z), 6),
                    ],
                },
            }
        )

    return {
        "ok": True,
        "preset": preset,
        "plate_name": plate_name,
        "bed_mm": [float(bed_width_mm), float(bed_depth_mm)],
        "margin_mm": float(margin_mm),
        "output_3mf": str(resolved_3mf),
        "sha256_3mf": sha256_file(resolved_3mf),
        "bytes_3mf": resolved_3mf.stat().st_size,
        "output_step": str(resolved_step),
        "sha256_step": sha256_file(resolved_step),
        "bytes_step": resolved_step.stat().st_size,
        "parts": parts_report,
    }


def _build_argument_parser() -> JsonArgumentParser:
    """Create the CLI argument parser for zero-GUI Bambu Lab .3mf plate generation."""
    parser = JsonArgumentParser(
        prog="bambu_3mf.py",
        description="Zero-GUI Tier 1 + Tier 2 Bambu Lab .3mf + paired .step plate packager.",
    )
    parser.add_argument(
        "--preset",
        choices=("gate1-coupon-plate",),
        default=None,
        help="Built-in plate preset (e.g., gate1-coupon-plate).",
    )
    parser.add_argument(
        "--part",
        action="append",
        default=[],
        help="Part spec '<step_path>[:name=<N>][:extruder=<1..4>]' (repeatable).",
    )
    parser.add_argument(
        "--bed",
        choices=tuple(BED_PRESETS_MM.keys()),
        default="256x256",
        help="Bambu Lab bed preset: 256x256 (X1C/P1S/A1) or 180x180 (A1 mini).",
    )
    parser.add_argument("--margin-mm", type=float, default=DEFAULT_MARGIN_MM)
    parser.add_argument("--plate-name", type=str, default=None)
    parser.add_argument("--output-3mf", type=pathlib.Path, required=True)
    parser.add_argument("--output-step", type=pathlib.Path, default=None)
    return parser


def _dispatch(argv: list[str] | None) -> dict[str, Any]:
    """Parse CLI flags and invoke `build_bambu_plate`."""
    parser = _build_argument_parser()
    args = parser.parse_args(argv)

    part_specs: list[PlatePartSpec] = []
    if args.preset is not None:
        part_specs.extend(_preset_parts(args.preset))
    for raw_part in args.part:
        part_specs.append(_parse_part_argument(raw_part))
    if not part_specs:
        raise BambuPackagerError(
            "INVALID_ARGUMENTS",
            "Specify --preset gate1-coupon-plate or at least one --part <step_path>...",
        )

    bed_width_mm, bed_depth_mm = BED_PRESETS_MM[args.bed]
    plate_name = args.plate_name or ("Gate 1 Coupon Plate" if args.preset == "gate1-coupon-plate" else "OwO Plate")
    return build_bambu_plate(
        part_specs=part_specs,
        output_3mf=args.output_3mf,
        output_step=args.output_step,
        bed_width_mm=bed_width_mm,
        bed_depth_mm=bed_depth_mm,
        margin_mm=float(args.margin_mm),
        plate_name=plate_name,
        preset=args.preset,
    )


def main(argv: list[str] | None = None) -> int:
    """Execute CLI with strict POSIX FD 1 JSON-only stdout protocol."""
    return int(run_json_cli(_dispatch, argv))


if __name__ == "__main__":
    raise SystemExit(main())

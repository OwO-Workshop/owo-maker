#!/usr/bin/env python3
"""Batched one-shot headless Blender 5.2 LTS CAD verification, render, and export runner.

Reads a schema-validated JSON job manifest passed after `-- <job.json>` and executes all
requested stages in ONE headless Blender process (zero eval/exec, zero network):
  1. CAD ingestion (build123d .glb/.obj/.stl/.step + KiCad pcb .glb with PBR materials)
     plus optional dimensional datum-drift checks
  2. Triangulated BVHTree.FromPolygons all-pairs collision & clearance matrix (with
     intentional-touch allowlist and solid-containment check) + synthetic
     12.5 x 7.0 x 18.0 mm USB-C overmold plug sweep
  3. bmesh watertight/manifold audit, inward-normal BVHTree raycast wall-thickness check
     (>= 0.80 mm FDM / >= 1.35 mm CNC), and > 45 deg downward overhang area (mm^2)
  4. Cycles Metal GPU + OpenImageDenoise (OIDN) macro QC PNG renders (with optional
     BLENDER_EEVEE preview engine and automatic CPU fallback on non-Metal hosts)
  5. OwO Studio .glb + components_manifest.json and mm-scaled STL handoff (1000.0x)

Writes the deterministic JSON report atomically (0o600 + fsync + os.replace) to `report_path`.
"""

from __future__ import annotations

import itertools
import json
import math
import os
import secrets
import sys
from pathlib import Path

import bmesh
import bpy
from mathutils import Euler, Vector
from mathutils.bvhtree import BVHTree

_COMMON_DIR = Path(__file__).resolve().parent
_BLENDER_DIR = _COMMON_DIR.parent
if str(_BLENDER_DIR) not in sys.path:
    sys.path.insert(0, str(_BLENDER_DIR))

from common.cad_import_bridge import (  # noqa: E402
    CANONICAL_FORWARD_AXIS,
    CANONICAL_UP_AXIS,
    MM,
    import_mesh_file,
    purge_orphan_datablock_by_name,
    resolve_temp_dir,
)

SCHEMA_VERSION = "1.0.0"
"""Supported JSON job manifest and report schema version."""

MM_PER_M = 1000.0
"""Meters-to-millimeters conversion factor."""

DEFAULT_FDM_MIN_WALL_MM = 0.80
"""Default minimum wall thickness threshold in millimeters for FDM/MJF printing."""

DEFAULT_CNC_MIN_WALL_MM = 1.35
"""Default minimum wall thickness threshold in millimeters for CNC 6061 aluminum."""

DEFAULT_OVERHANG_ANGLE_DEG = 45.0
"""Default unsupported downward overhang angle from vertical in degrees."""

DEFAULT_BED_CONTACT_TOLERANCE_MM = 0.05
"""Height above a mesh's minimum Z treated as resting on the build plate rather than overhanging."""

DEFAULT_USBC_PLUG_WIDTH_MM = 12.5
"""ADR-0011 synthetic USB-C overmold plug width in millimeters."""

DEFAULT_USBC_PLUG_HEIGHT_MM = 7.0
"""ADR-0011 synthetic USB-C overmold plug height in millimeters."""

DEFAULT_USBC_PLUG_LENGTH_MM = 18.0
"""ADR-0011 synthetic USB-C overmold plug sweep length in millimeters."""

DEFAULT_STL_EXPORT_SCALE = 1000.0
"""Default global_scale converting Blender meters to millimeters on STL export."""

WALL_RAY_OFFSET_M = 1e-6
"""1-micron inward raycast offset preventing self-intersection on the originating triangle."""

MIN_VALID_WALL_THICKNESS_MM = 0.01
"""10-micron minimum wall-thickness floor filtering grazing numerical noise near corners."""

OPPOSING_NORMAL_DOT_MAX = -0.25
"""Maximum dot product between launch and hit face normals to accept as an opposing wall hit."""

CONTAINMENT_RAY_STEP_M = 1e-5
"""Step advance along parity raycasts so repeated intersections do not stall on the same triangle."""

CONTAINMENT_MAX_RAY_HITS = 64
"""Upper bound on parity raycast bounces preventing infinite loops on degenerate geometry."""

ALLOWED_TOP_LEVEL_KEYS = frozenset(
    {
        "schema_version",
        "report_path",
        "inputs",
        "datum_checks",
        "collision_matrix",
        "usbc_port_sweeps",
        "mesh_audits",
        "renders",
        "glb_export",
        "stl_exports",
    }
)
"""Allowlisted top-level JSON manifest keys; unknown keys fail validation closed."""

ALLOWED_RENDER_ENGINES = frozenset({"CYCLES", "BLENDER_EEVEE"})
"""Permitted Blender 5.2 render engine identifiers."""

ALLOWED_AXES = frozenset({"X", "Y", "Z", "NEGATIVE_X", "NEGATIVE_Y", "NEGATIVE_Z"})
"""Valid Blender 5.2 OBJ/STL axis identifiers."""

STUDIO_COLLECTION_NAME = "Headless_QC_Studio"
"""Temporary collection name holding studio lights and cameras excluded from CAD exports."""

PNG_MAGIC_HEADER = b"\x89PNG\r\n\x1a\n"
"""Required 8-byte PNG signature verified after headless render writes."""


class JobValidationError(ValueError):
    """Raised when a headless runner JSON job manifest fails strict schema validation."""


def _get_or_default(mapping: dict, key: str, default):
    """Return mapping[key] when present and non-None, otherwise default."""
    value = mapping.get(key)
    return default if value is None else value


def _is_number(value) -> bool:
    """Return True if value is a finite int or float (excluding bool)."""
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def _validate_vec3(value, field_name: str) -> tuple[float, float, float]:
    """Validate and convert a JSON 3-element numeric vector into a float 3-tuple."""
    if not isinstance(value, list) or len(value) != 3 or not all(_is_number(v) for v in value):
        raise JobValidationError(f"{field_name} must be a 3-element array of finite numbers")
    return (float(value[0]), float(value[1]), float(value[2]))


def _validate_non_empty_str(value, field_name: str) -> str:
    """Validate that value is a non-empty string without NUL bytes."""
    if not isinstance(value, str) or not value.strip() or "\x00" in value:
        raise JobValidationError(f"{field_name} must be a non-empty string without NUL bytes")
    return value


def _validate_optional_list(value, field_name: str) -> list:
    """Validate that an optional manifest section is either omitted/None or a JSON list."""
    if value is None:
        return []
    if not isinstance(value, list):
        raise JobValidationError(f"{field_name} must be a JSON array")
    return value


def validate_job_spec(spec) -> dict:
    """Validate a decoded JSON job manifest fail-closed before touching Blender state."""
    if not isinstance(spec, dict):
        raise JobValidationError("Job manifest root must be a JSON object")

    unknown = set(spec.keys()) - ALLOWED_TOP_LEVEL_KEYS
    if unknown:
        raise JobValidationError(f"Unknown top-level job manifest keys: {sorted(unknown)}")

    if spec.get("schema_version") != SCHEMA_VERSION:
        raise JobValidationError(
            f"Unsupported schema_version {spec.get('schema_version')!r}; expected {SCHEMA_VERSION!r}"
        )

    _validate_non_empty_str(spec.get("report_path"), "report_path")

    inputs = spec.get("inputs")
    if not isinstance(inputs, list) or len(inputs) == 0:
        raise JobValidationError("inputs must be a non-empty list of CAD input specifications")

    seen_names: set[str] = set()
    for idx, entry in enumerate(inputs):
        if not isinstance(entry, dict):
            raise JobValidationError(f"inputs[{idx}] must be a JSON object")
        name = _validate_non_empty_str(entry.get("name"), f"inputs[{idx}].name")
        if name in seen_names:
            raise JobValidationError(f"Duplicate CAD input name: {name!r}")
        seen_names.add(name)
        _validate_non_empty_str(entry.get("path"), f"inputs[{idx}].path")
        if entry.get("role") is not None:
            _validate_non_empty_str(entry["role"], f"inputs[{idx}].role")
        if entry.get("unit_scale") is not None:
            if not _is_number(entry["unit_scale"]) or entry["unit_scale"] <= 0.0:
                raise JobValidationError(f"inputs[{idx}].unit_scale must be a positive number")
        if entry.get("location_mm") is not None:
            _validate_vec3(entry["location_mm"], f"inputs[{idx}].location_mm")
        if entry.get("rotation_deg") is not None:
            _validate_vec3(entry["rotation_deg"], f"inputs[{idx}].rotation_deg")
        if entry.get("forward_axis") is not None and entry["forward_axis"] not in ALLOWED_AXES:
            raise JobValidationError(f"inputs[{idx}].forward_axis must be one of {sorted(ALLOWED_AXES)}")
        if entry.get("up_axis") is not None and entry["up_axis"] not in ALLOWED_AXES:
            raise JobValidationError(f"inputs[{idx}].up_axis must be one of {sorted(ALLOWED_AXES)}")
        if entry.get("fallback_color_rgb") is not None:
            rgb = _validate_vec3(entry["fallback_color_rgb"], f"inputs[{idx}].fallback_color_rgb")
            if any(channel < 0.0 or channel > 1.0 for channel in rgb):
                raise JobValidationError(f"inputs[{idx}].fallback_color_rgb channels must be in [0.0, 1.0]")
        if entry.get("preserve_materials") is not None and not isinstance(entry["preserve_materials"], bool):
            raise JobValidationError(f"inputs[{idx}].preserve_materials must be a boolean")
        if entry.get("step_converter_cmd") is not None:
            cmd = entry["step_converter_cmd"]
            if (
                not isinstance(cmd, list)
                or not cmd
                or not all(isinstance(arg, str) and arg and "\x00" not in arg for arg in cmd)
            ):
                raise JobValidationError(
                    f"inputs[{idx}].step_converter_cmd must be a non-empty list of NUL-free strings"
                )

    for idx, check in enumerate(_validate_optional_list(spec.get("datum_checks"), "datum_checks")):
        if not isinstance(check, dict):
            raise JobValidationError(f"datum_checks[{idx}] must be a JSON object")
        _validate_non_empty_str(check.get("name"), f"datum_checks[{idx}].name")
        tolerance_mm = _get_or_default(check, "tolerance_mm", 0.05)
        if not _is_number(tolerance_mm) or tolerance_mm < 0.0:
            raise JobValidationError(f"datum_checks[{idx}].tolerance_mm must be >= 0")
        for key in ("expected_min_mm", "expected_max_mm", "expected_size_mm", "expected_center_mm"):
            if check.get(key) is not None:
                _validate_vec3(check[key], f"datum_checks[{idx}].{key}")

    matrix_config = spec.get("collision_matrix")
    if matrix_config is not None:
        if not isinstance(matrix_config, dict):
            raise JobValidationError("collision_matrix must be a JSON object")
        if not isinstance(matrix_config.get("enabled"), bool):
            raise JobValidationError("collision_matrix.enabled must be a boolean")
        allowlist = _validate_optional_list(
            matrix_config.get("intentional_touch_allowlist"),
            "collision_matrix.intentional_touch_allowlist",
        )
        for idx, pair in enumerate(allowlist):
            if not isinstance(pair, list) or len(pair) != 2:
                raise JobValidationError(
                    f"collision_matrix.intentional_touch_allowlist[{idx}] must be a 2-string array"
                )
            _validate_non_empty_str(pair[0], f"collision_matrix.intentional_touch_allowlist[{idx}][0]")
            _validate_non_empty_str(pair[1], f"collision_matrix.intentional_touch_allowlist[{idx}][1]")

    for idx, sweep in enumerate(_validate_optional_list(spec.get("usbc_port_sweeps"), "usbc_port_sweeps")):
        if not isinstance(sweep, dict):
            raise JobValidationError(f"usbc_port_sweeps[{idx}] must be a JSON object")
        _validate_non_empty_str(sweep.get("name"), f"usbc_port_sweeps[{idx}].name")
        _validate_vec3(sweep.get("origin_mm"), f"usbc_port_sweeps[{idx}].origin_mm")
        axis = _validate_vec3(sweep.get("axis"), f"usbc_port_sweeps[{idx}].axis")
        if Vector(axis).length < 1e-6:
            raise JobValidationError(f"usbc_port_sweeps[{idx}].axis must be non-zero")
        if sweep.get("up_axis") is not None:
            up_vec = _validate_vec3(sweep["up_axis"], f"usbc_port_sweeps[{idx}].up_axis")
            if Vector(up_vec).length < 1e-6:
                raise JobValidationError(f"usbc_port_sweeps[{idx}].up_axis must be non-zero")
        for dim_key, default_val in (
            ("width_mm", DEFAULT_USBC_PLUG_WIDTH_MM),
            ("height_mm", DEFAULT_USBC_PLUG_HEIGHT_MM),
            ("length_mm", DEFAULT_USBC_PLUG_LENGTH_MM),
        ):
            dim_val = _get_or_default(sweep, dim_key, default_val)
            if not _is_number(dim_val) or dim_val <= 0.0:
                raise JobValidationError(f"usbc_port_sweeps[{idx}].{dim_key} must be positive")
        ignore_parts = _validate_optional_list(sweep.get("ignore_parts"), f"usbc_port_sweeps[{idx}].ignore_parts")
        for p_idx, part_name in enumerate(ignore_parts):
            _validate_non_empty_str(part_name, f"usbc_port_sweeps[{idx}].ignore_parts[{p_idx}]")

    audit_config = spec.get("mesh_audits")
    if audit_config is not None:
        if not isinstance(audit_config, dict):
            raise JobValidationError("mesh_audits must be a JSON object")
        if not isinstance(audit_config.get("enabled"), bool):
            raise JobValidationError("mesh_audits.enabled must be a boolean")
        if audit_config.get("parts") is not None:
            parts = _validate_optional_list(audit_config["parts"], "mesh_audits.parts")
            for p_idx, part_name in enumerate(parts):
                _validate_non_empty_str(part_name, f"mesh_audits.parts[{p_idx}]")
        for wall_key, default_val in (
            ("fdm_min_wall_mm", DEFAULT_FDM_MIN_WALL_MM),
            ("cnc_min_wall_mm", DEFAULT_CNC_MIN_WALL_MM),
        ):
            val = _get_or_default(audit_config, wall_key, default_val)
            if not _is_number(val) or val <= 0.0:
                raise JobValidationError(f"mesh_audits.{wall_key} must be positive")
        overhang_deg = _get_or_default(audit_config, "overhang_angle_deg", DEFAULT_OVERHANG_ANGLE_DEG)
        if not _is_number(overhang_deg) or overhang_deg <= 0.0 or overhang_deg >= 90.0:
            raise JobValidationError("mesh_audits.overhang_angle_deg must be strictly between 0 and 90")
        bed_tol = _get_or_default(audit_config, "bed_contact_tolerance_mm", DEFAULT_BED_CONTACT_TOLERANCE_MM)
        if not _is_number(bed_tol) or bed_tol < 0.0:
            raise JobValidationError("mesh_audits.bed_contact_tolerance_mm must be >= 0")
        if audit_config.get("require_watertight") is not None and not isinstance(
            audit_config["require_watertight"], bool
        ):
            raise JobValidationError("mesh_audits.require_watertight must be a boolean")

    for idx, render in enumerate(_validate_optional_list(spec.get("renders"), "renders")):
        if not isinstance(render, dict):
            raise JobValidationError(f"renders[{idx}] must be a JSON object")
        _validate_non_empty_str(render.get("name"), f"renders[{idx}].name")
        _validate_non_empty_str(render.get("output_path"), f"renders[{idx}].output_path")
        cam_loc = _validate_vec3(render.get("camera_location_mm"), f"renders[{idx}].camera_location_mm")
        cam_target = _validate_vec3(render.get("camera_target_mm"), f"renders[{idx}].camera_target_mm")
        if (Vector(cam_target) - Vector(cam_loc)).length < 1e-6:
            raise JobValidationError(f"renders[{idx}] camera_location_mm and camera_target_mm must differ")
        engine = _get_or_default(render, "engine", "CYCLES")
        if engine not in ALLOWED_RENDER_ENGINES:
            raise JobValidationError(
                f"renders[{idx}].engine must be one of {sorted(ALLOWED_RENDER_ENGINES)}"
            )
        lens_mm = _get_or_default(render, "lens_mm", 50.0)
        if not _is_number(lens_mm) or lens_mm <= 0.0:
            raise JobValidationError(f"renders[{idx}].lens_mm must be positive")
        exposure = _get_or_default(render, "exposure", 0.0)
        if not _is_number(exposure):
            raise JobValidationError(f"renders[{idx}].exposure must be a finite number")
        for int_key, default_val in (("width", 640), ("height", 480), ("samples", 32)):
            val = _get_or_default(render, int_key, default_val)
            if not isinstance(val, int) or isinstance(val, bool) or val <= 0:
                raise JobValidationError(f"renders[{idx}].{int_key} must be a positive integer")

    glb_export = spec.get("glb_export")
    if glb_export is not None:
        if not isinstance(glb_export, dict):
            raise JobValidationError("glb_export must be a JSON object")
        _validate_non_empty_str(glb_export.get("output_path"), "glb_export.output_path")
        if glb_export.get("manifest_path") is not None:
            _validate_non_empty_str(glb_export["manifest_path"], "glb_export.manifest_path")

    for idx, stl_spec in enumerate(_validate_optional_list(spec.get("stl_exports"), "stl_exports")):
        if not isinstance(stl_spec, dict):
            raise JobValidationError(f"stl_exports[{idx}] must be a JSON object")
        _validate_non_empty_str(stl_spec.get("name"), f"stl_exports[{idx}].name")
        _validate_non_empty_str(stl_spec.get("output_path"), f"stl_exports[{idx}].output_path")
        scale = _get_or_default(stl_spec, "global_scale", DEFAULT_STL_EXPORT_SCALE)
        if not _is_number(scale) or scale <= 0.0:
            raise JobValidationError(f"stl_exports[{idx}].global_scale must be positive")

    return spec


def _safe_unlink(path: Path) -> None:
    """Attempt to unlink a temporary staging file, logging errors to stderr without masking failures."""
    try:
        path.unlink(missing_ok=True)
    except OSError as exc:
        print(f"[headless_runner] WARNING: failed to remove temp file {path}: {exc}", file=sys.stderr)


def _atomic_write_json(path: Path, payload: dict, private_mode: bool = False) -> None:
    """Write deterministic JSON atomically via temp file + fsync + os.replace."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    encoded = (json.dumps(payload, indent=2, sort_keys=False, allow_nan=False) + "\n").encode("utf-8")
    tmp_path = target.parent / f".{target.name}.{secrets.token_hex(8)}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    mode = 0o600 if private_mode else 0o644
    fd = os.open(str(tmp_path), flags, mode)
    fd_open = True
    try:
        if private_mode:
            os.fchmod(fd, 0o600)
        view = memoryview(encoded)
        written = 0
        while written < len(view):
            written += os.write(fd, view[written:])
        os.fsync(fd)
        os.close(fd)
        fd_open = False
        os.replace(str(tmp_path), str(target))
    except BaseException:
        if fd_open:
            os.close(fd)
        _safe_unlink(tmp_path)
        raise


def _ensure_fallback_material(obj, color_rgb=(0.14, 0.16, 0.20)):
    """Attach a neutral matte PBR material when an imported mesh carries zero material slots."""
    if len(obj.data.materials) > 0:
        return
    mat = bpy.data.materials.new(f"{obj.name}_DefaultMat")
    bsdf = mat.node_tree.nodes.get("Principled BSDF")
    if bsdf is not None:
        bsdf.inputs["Base Color"].default_value = (*color_rgb, 1.0)
        bsdf.inputs["Roughness"].default_value = 0.42
        bsdf.inputs["Metallic"].default_value = 0.20
    obj.data.materials.append(mat)


def _points_bbox_mm(points_m: list[Vector]) -> dict:
    """Compute exact world-space millimeter bounding box from evaluated meter-space points."""
    if not points_m:
        zeros = [0.0, 0.0, 0.0]
        return {"min_mm": zeros, "max_mm": zeros, "size_mm": zeros, "center_mm": zeros}
    xs = [pt.x * MM_PER_M for pt in points_m]
    ys = [pt.y * MM_PER_M for pt in points_m]
    zs = [pt.z * MM_PER_M for pt in points_m]
    min_mm = [round(min(xs), 4), round(min(ys), 4), round(min(zs), 4)]
    max_mm = [round(max(xs), 4), round(max(ys), 4), round(max(zs), 4)]
    size_mm = [
        round(max_mm[0] - min_mm[0], 4),
        round(max_mm[1] - min_mm[1], 4),
        round(max_mm[2] - min_mm[2], 4),
    ]
    center_mm = [
        round(0.5 * (min_mm[0] + max_mm[0]), 4),
        round(0.5 * (min_mm[1] + max_mm[1]), 4),
        round(0.5 * (min_mm[2] + max_mm[2]), 4),
    ]
    return {
        "min_mm": min_mm,
        "max_mm": max_mm,
        "size_mm": size_mm,
        "center_mm": center_mm,
    }


def _extract_world_triangulated_mesh(obj, depsgraph, build_bvh: bool):
    """Extract evaluated world vertices, triangle indices, and optional BVHTree/sample points."""
    eval_obj = obj.evaluated_get(depsgraph)
    eval_mesh = eval_obj.to_mesh()
    try:
        eval_mesh.calc_loop_triangles()
        mat = obj.matrix_world.copy()
        verts = [mat @ v.co for v in eval_mesh.vertices]
        tris = [tuple(lt.vertices) for lt in eval_mesh.loop_triangles]
        entry = {
            "verts": verts,
            "tris": tris,
            "bvh": None,
            "sample_points": None,
        }
        if build_bvh:
            centroids = [(verts[a] + verts[b] + verts[c]) * (1.0 / 3.0) for (a, b, c) in tris]
            edge_midpoints = []
            seen_edges = set()
            for a, b, c in tris:
                for u, v in ((a, b), (b, c), (c, a)):
                    key = (u, v) if u < v else (v, u)
                    if key not in seen_edges:
                        seen_edges.add(key)
                        edge_midpoints.append((verts[u] + verts[v]) * 0.5)
            entry["bvh"] = BVHTree.FromPolygons(verts, tris, all_triangles=True)
            entry["sample_points"] = (verts, centroids, edge_midpoints)
        return entry
    finally:
        eval_obj.to_mesh_clear()


def _is_point_inside_bvh(point: Vector, bvh: BVHTree) -> bool:
    """Return True if point lies strictly inside a closed mesh via odd-parity raycast."""
    direction = Vector((0.73105, 0.52137, 0.44019)).normalized()
    origin = point.copy()
    hit_count = 0
    for _ in range(CONTAINMENT_MAX_RAY_HITS):
        hit_loc, _hit_normal, _hit_idx, _hit_dist = bvh.ray_cast(origin, direction)
        if hit_loc is None:
            break
        hit_count += 1
        origin = hit_loc + direction * CONTAINMENT_RAY_STEP_M
    return (hit_count % 2) == 1


def _min_bvh_distance_mm(mesh_a: dict, mesh_b: dict) -> float | None:
    """Compute minimum separation distance in millimeters between two non-overlapping BVH meshes."""
    if not mesh_a["tris"] or not mesh_b["tris"]:
        return None
    best_m = float("inf")
    for source_mesh, target_bvh in ((mesh_a, mesh_b["bvh"]), (mesh_b, mesh_a["bvh"])):
        for point in itertools.chain(*source_mesh["sample_points"]):
            _loc, _norm, _idx, dist = target_bvh.find_nearest(point)
            if dist is not None and dist < best_m:
                best_m = dist
    return round(best_m * MM_PER_M, 4) if math.isfinite(best_m) else None


def _build_synthetic_plug_bvh(sweep_spec: dict) -> tuple[dict, dict]:
    """Construct a right-handed outward-wound triangulated BVHTree box for a USB-C plug sweep."""
    origin_mm = Vector(sweep_spec["origin_mm"])
    axis = Vector(sweep_spec["axis"]).normalized()
    up_hint = Vector(_get_or_default(sweep_spec, "up_axis", [0.0, 0.0, 1.0])).normalized()
    if abs(axis.dot(up_hint)) > 0.999:
        up_hint = Vector((0.0, 1.0, 0.0)) if abs(axis.y) < 0.9 else Vector((1.0, 0.0, 0.0))

    # Right-handed basis (side_u, side_v, axis) with side_v aligned toward +up_hint.
    side_u = up_hint.cross(axis).normalized()
    side_v = axis.cross(side_u).normalized()

    half_w = float(_get_or_default(sweep_spec, "width_mm", DEFAULT_USBC_PLUG_WIDTH_MM)) * 0.5 * MM
    half_h = float(_get_or_default(sweep_spec, "height_mm", DEFAULT_USBC_PLUG_HEIGHT_MM)) * 0.5 * MM
    length_m = float(_get_or_default(sweep_spec, "length_mm", DEFAULT_USBC_PLUG_LENGTH_MM)) * MM
    origin_m = origin_mm * MM

    verts = [
        origin_m + side_u * (-half_w) + side_v * (-half_h),
        origin_m + side_u * (+half_w) + side_v * (-half_h),
        origin_m + side_u * (+half_w) + side_v * (+half_h),
        origin_m + side_u * (-half_w) + side_v * (+half_h),
        origin_m + side_u * (-half_w) + side_v * (-half_h) + axis * length_m,
        origin_m + side_u * (+half_w) + side_v * (-half_h) + axis * length_m,
        origin_m + side_u * (+half_w) + side_v * (+half_h) + axis * length_m,
        origin_m + side_u * (-half_w) + side_v * (+half_h) + axis * length_m,
    ]
    tris = [
        (0, 3, 2), (0, 2, 1),
        (4, 5, 6), (4, 6, 7),
        (0, 1, 5), (0, 5, 4),
        (1, 2, 6), (1, 6, 5),
        (2, 3, 7), (2, 7, 6),
        (3, 0, 4), (3, 4, 7),
    ]
    centroids = [(verts[a] + verts[b] + verts[c]) * (1.0 / 3.0) for (a, b, c) in tris]
    bvh = BVHTree.FromPolygons(verts, tris, all_triangles=True)
    bbox_mm = _points_bbox_mm(verts)
    center_m = origin_m + axis * (length_m * 0.5)
    return {
        "verts": verts,
        "tris": tris,
        "bvh": bvh,
        "center_m": center_m,
        "sample_points": (verts, centroids),
    }, bbox_mm


def _run_datum_checks(imported_by_name: dict, checks: list[dict]) -> list[dict]:
    """Evaluate configured dimensional datum checks against imported part bounding boxes."""
    results = []
    for check in checks:
        name = check["name"]
        if name not in imported_by_name:
            results.append(
                {
                    "name": name,
                    "passed": False,
                    "tolerance_mm": None,
                    "max_drift_mm": None,
                    "actual_bbox_mm": None,
                    "error": f"Part {name!r} was not imported",
                }
            )
            continue
        bbox = imported_by_name[name]["bbox_mm"]
        tolerance_mm = float(_get_or_default(check, "tolerance_mm", 0.05))
        drifts = []
        for field_key, bbox_key in (
            ("expected_min_mm", "min_mm"),
            ("expected_max_mm", "max_mm"),
            ("expected_size_mm", "size_mm"),
            ("expected_center_mm", "center_mm"),
        ):
            expected = check.get(field_key)
            if expected is not None:
                actual = bbox[bbox_key]
                drifts.extend(abs(actual[i] - float(expected[i])) for i in range(3))
        max_drift = round(max(drifts), 4) if drifts else 0.0
        results.append(
            {
                "name": name,
                "passed": max_drift <= tolerance_mm + 1e-6,
                "tolerance_mm": tolerance_mm,
                "max_drift_mm": max_drift,
                "actual_bbox_mm": bbox,
                "error": None,
            }
        )
    return results


def _run_collision_matrix(bvh_map: dict, matrix_config: dict) -> dict:
    """Compute all-pairs triangulated BVHTree overlap, containment, and minimum clearances."""
    allowlist = {
        frozenset((str(pair[0]), str(pair[1])))
        for pair in _get_or_default(matrix_config, "intentional_touch_allowlist", [])
    }
    names = sorted(bvh_map.keys())
    pairs = []
    collision_count = 0
    allowed_touch_count = 0

    for idx_a in range(len(names)):
        name_a = names[idx_a]
        mesh_a = bvh_map[name_a]
        for idx_b in range(idx_a + 1, len(names)):
            name_b = names[idx_b]
            mesh_b = bvh_map[name_b]
            overlap_pairs = mesh_a["bvh"].overlap(mesh_b["bvh"])
            overlap_count = len(overlap_pairs)
            contained = False
            if overlap_count == 0 and mesh_a["verts"] and mesh_b["verts"]:
                contained = _is_point_inside_bvh(mesh_a["verts"][0], mesh_b["bvh"]) or _is_point_inside_bvh(
                    mesh_b["verts"][0], mesh_a["bvh"]
                )

            is_allowlisted = frozenset((name_a, name_b)) in allowlist
            if overlap_count > 0 or contained:
                min_clearance_mm = 0.0
                if is_allowlisted and not contained:
                    colliding = False
                    allowed_touch = True
                    allowed_touch_count += 1
                else:
                    colliding = True
                    allowed_touch = False
                    collision_count += 1
            else:
                colliding = False
                allowed_touch = False
                dist = _min_bvh_distance_mm(mesh_a, mesh_b)
                min_clearance_mm = 0.0 if dist is None else dist

            pairs.append(
                {
                    "part_a": name_a,
                    "part_b": name_b,
                    "colliding": colliding,
                    "allowed_touch": allowed_touch,
                    "overlap_triangle_pairs": overlap_count,
                    "min_clearance_mm": min_clearance_mm,
                }
            )

    return {
        "passed": collision_count == 0,
        "total_pairs": len(pairs),
        "collision_count": collision_count,
        "allowed_touch_count": allowed_touch_count,
        "pairs": pairs,
    }


def _run_usbc_sweeps(bvh_map: dict, sweeps: list[dict]) -> list[dict]:
    """Run synthetic 12.5 x 7.0 x 18.0 mm USB-C plug clearance sweeps against scene meshes."""
    results = []
    for sweep in sweeps:
        plug_mesh, plug_bbox = _build_synthetic_plug_bvh(sweep)
        ignored = set(_get_or_default(sweep, "ignore_parts", []))
        obstructed_by = []
        min_clearance_mm = float("inf")

        for part_name in sorted(bvh_map.keys()):
            if part_name in ignored:
                continue
            part_mesh = bvh_map[part_name]
            overlaps = bool(plug_mesh["bvh"].overlap(part_mesh["bvh"]))
            contained = not overlaps and (
                _is_point_inside_bvh(plug_mesh["center_m"], part_mesh["bvh"])
                or (bool(part_mesh["verts"]) and _is_point_inside_bvh(part_mesh["verts"][0], plug_mesh["bvh"]))
            )
            if overlaps or contained:
                obstructed_by.append(part_name)
                min_clearance_mm = 0.0
            elif min_clearance_mm > 0.0:
                dist = _min_bvh_distance_mm(plug_mesh, part_mesh)
                if dist is not None and dist < min_clearance_mm:
                    min_clearance_mm = dist

        results.append(
            {
                "name": sweep["name"],
                "passed": len(obstructed_by) == 0,
                "obstructed_by": obstructed_by,
                "min_clearance_mm": (
                    round(min_clearance_mm, 4) if math.isfinite(min_clearance_mm) else None
                ),
                "plug_bbox_mm": plug_bbox,
            }
        )
    return results


def _audit_single_mesh(
    name: str,
    obj,
    depsgraph,
    fdm_min_wall_mm: float,
    cnc_min_wall_mm: float,
    overhang_angle_deg: float,
    bed_contact_tolerance_mm: float,
) -> dict:
    """Audit one mesh for bmesh manifoldness, signed volume, wall thickness, and overhangs."""
    eval_obj = obj.evaluated_get(depsgraph)
    eval_mesh = eval_obj.to_mesh()
    bm = bmesh.new()
    try:
        bm.from_mesh(eval_mesh)
        bmesh.ops.transform(bm, matrix=obj.matrix_world, verts=bm.verts)
        bm.verts.ensure_lookup_table()
        bm.edges.ensure_lookup_table()
        bm.faces.ensure_lookup_table()
        bm.normal_update()

        non_manifold_edges = sum(1 for e in bm.edges if not e.is_manifold)
        boundary_edges = sum(1 for e in bm.edges if e.is_boundary)
        non_manifold_verts = sum(1 for v in bm.verts if not v.is_manifold)
        non_contiguous_edges = sum(1 for e in bm.edges if not e.is_contiguous)
        signed_volume_mm3 = bm.calc_volume(signed=True) * (MM_PER_M**3)
        is_watertight = (
            len(bm.faces) > 0
            and non_manifold_edges == 0
            and non_manifold_verts == 0
            and non_contiguous_edges == 0
            and signed_volume_mm3 > 0.0
        )

        # Downward overhang area (> overhang_angle_deg from vertical, strictly above build plate).
        min_z_m = min((v.co.z for v in bm.verts), default=0.0)
        bed_z_cutoff_m = min_z_m + bed_contact_tolerance_mm * MM
        overhang_normal_z_max = -math.sin(math.radians(overhang_angle_deg)) - 1e-6
        overhang_area_m2 = 0.0
        for face in bm.faces:
            if face.normal.z < overhang_normal_z_max:
                centroid = face.calc_center_median()
                if centroid.z > bed_z_cutoff_m:
                    overhang_area_m2 += face.calc_area()
        overhang_area_mm2 = overhang_area_m2 * (MM_PER_M**2)

        # Triangulate and run inward-normal BVHTree raycasts for outward-oriented solids.
        min_wall_mm: float | None = None
        if signed_volume_mm3 > 0.0:
            bmesh.ops.triangulate(bm, faces=bm.faces)
            bm.verts.index_update()
            bm.verts.ensure_lookup_table()
            bm.faces.ensure_lookup_table()
            bm.normal_update()

            verts = [v.co.copy() for v in bm.verts]
            tris = [tuple(v.index for v in f.verts) for f in bm.faces if len(f.verts) == 3]
            bvh = BVHTree.FromPolygons(verts, tris, all_triangles=True)

            for tri_idx, (ia, ib, ic) in enumerate(tris):
                va, vb, vc = verts[ia], verts[ib], verts[ic]
                cross = (vb - va).cross(vc - va)
                if cross.length < 1e-12:
                    continue
                normal = cross.normalized()
                centroid = (va + vb + vc) * (1.0 / 3.0)
                ray_origin = centroid - normal * WALL_RAY_OFFSET_M
                ray_dir = -normal
                hit_loc, hit_normal, hit_idx, hit_dist = bvh.ray_cast(ray_origin, ray_dir)
                if hit_loc is None or hit_idx == tri_idx or hit_normal is None:
                    continue
                if hit_normal.dot(normal) > OPPOSING_NORMAL_DOT_MAX:
                    continue
                thickness_mm = (hit_dist + WALL_RAY_OFFSET_M) * MM_PER_M
                if thickness_mm < MIN_VALID_WALL_THICKNESS_MM:
                    continue
                if min_wall_mm is None or thickness_mm < min_wall_mm:
                    min_wall_mm = thickness_mm

        passes_fdm = min_wall_mm is not None and min_wall_mm >= fdm_min_wall_mm - 1e-4
        passes_cnc = min_wall_mm is not None and min_wall_mm >= cnc_min_wall_mm - 1e-4
        return {
            "name": name,
            "is_watertight": is_watertight,
            "non_manifold_edges": non_manifold_edges,
            "boundary_edges": boundary_edges,
            "non_manifold_verts": non_manifold_verts,
            "non_contiguous_edges": non_contiguous_edges,
            "signed_volume_mm3": round(signed_volume_mm3, 4),
            "min_wall_thickness_mm": round(min_wall_mm, 4) if min_wall_mm is not None else None,
            "fdm_min_wall_mm": fdm_min_wall_mm,
            "cnc_min_wall_mm": cnc_min_wall_mm,
            "passes_fdm_wall_thickness": passes_fdm,
            "passes_cnc_wall_thickness": passes_cnc,
            "overhang_angle_deg": overhang_angle_deg,
            "overhang_area_mm2": round(overhang_area_mm2, 4),
        }
    finally:
        bm.free()
        eval_obj.to_mesh_clear()


def _configure_render_engine(
    scene,
    engine: str,
    samples: int,
    width: int,
    height: int,
    use_denoising: bool,
    exposure: float,
):
    """Configure Cycles Metal+OIDN (with CPU fallback) or BLENDER_EEVEE on scene."""
    scene.render.resolution_x = width
    scene.render.resolution_y = height
    scene.render.resolution_percentage = 100
    scene.render.image_settings.file_format = "PNG"
    scene.render.image_settings.color_mode = "RGBA"
    scene.view_settings.view_transform = "AgX"
    scene.view_settings.exposure = exposure

    if engine == "BLENDER_EEVEE":
        scene.render.engine = "BLENDER_EEVEE"
        if hasattr(scene, "eevee") and hasattr(scene.eevee, "taa_render_samples"):
            scene.eevee.taa_render_samples = samples
        return "BLENDER_EEVEE", "GPU", "NONE"

    scene.render.engine = "CYCLES"
    scene.cycles.samples = samples
    scene.cycles.use_adaptive_sampling = True
    scene.cycles.adaptive_threshold = 0.02
    scene.cycles.use_denoising = use_denoising
    denoiser_used = "NONE"
    if use_denoising and hasattr(scene.cycles, "denoiser"):
        try:
            scene.cycles.denoiser = "OPENIMAGEDENOISE"
            denoiser_used = "OPENIMAGEDENOISE"
        except TypeError:
            denoiser_used = str(getattr(scene.cycles, "denoiser", "DEFAULT"))

    scene.cycles.max_bounces = 6
    scene.cycles.diffuse_bounces = 3
    scene.cycles.glossy_bounces = 3

    metal_ok = False
    cycles_addon = bpy.context.preferences.addons.get("cycles")
    if cycles_addon is not None:
        prefs = cycles_addon.preferences
        try:
            prefs.compute_device_type = "METAL"
            prefs.get_devices()
            for dev in prefs.devices:
                if dev.type == "METAL":
                    dev.use = True
                    metal_ok = True
                else:
                    dev.use = False
            if not metal_ok:
                prefs.compute_device_type = "NONE"
        except (TypeError, RuntimeError):
            metal_ok = False

    compute_device = "GPU" if metal_ok else "CPU"
    scene.cycles.device = compute_device
    return "CYCLES", compute_device, denoiser_used


def _setup_qc_studio(scene, target_mm: tuple[float, float, float]):
    """Create a neutral studio world and 3-point area light rig inside STUDIO_COLLECTION_NAME."""
    studio_collection = bpy.data.collections.get(STUDIO_COLLECTION_NAME)
    if studio_collection is None:
        studio_collection = bpy.data.collections.new(STUDIO_COLLECTION_NAME)
        scene.collection.children.link(studio_collection)
    orphan_keys = set()
    for obj in list(studio_collection.objects):
        if obj.data is not None:
            orphan_keys.add((obj.type, obj.data.name))
        bpy.data.objects.remove(obj, do_unlink=True)
    for obj_type, datablock_name in orphan_keys:
        purge_orphan_datablock_by_name(obj_type, datablock_name)

    world = bpy.data.worlds.get("Headless_QC_World") or bpy.data.worlds.new("Headless_QC_World")
    scene.world = world
    node_tree = world.node_tree
    node_tree.nodes.clear()
    output_node = node_tree.nodes.new("ShaderNodeOutputWorld")
    background_node = node_tree.nodes.new("ShaderNodeBackground")
    background_node.inputs["Color"].default_value = (0.04, 0.045, 0.055, 1.0)
    background_node.inputs["Strength"].default_value = 0.65
    node_tree.links.new(background_node.outputs["Background"], output_node.inputs["Surface"])

    target_vec = Vector(target_mm) * MM
    lights_config = (
        ("QC_Key_Light", (-220.0, -180.0, 240.0), 12.0, 260.0),
        ("QC_Fill_Light", (240.0, -140.0, 140.0), 6.0, 280.0),
        ("QC_Rim_Light", (0.0, 260.0, 180.0), 8.0, 240.0),
    )
    for light_name, offset_mm, energy, size_mm in lights_config:
        light_data = bpy.data.lights.new(light_name, type="AREA")
        light_data.energy = energy
        light_data.size = size_mm * MM
        light_obj = bpy.data.objects.new(light_name, light_data)
        studio_collection.objects.link(light_obj)
        light_obj.location = target_vec + Vector(offset_mm) * MM
        direction = target_vec - light_obj.location
        light_obj.rotation_euler = direction.to_track_quat("-Z", "Y").to_euler()
    return studio_collection


def _run_renders(renders: list[dict]) -> list[dict]:
    """Render all configured macro QC PNG plates in the active Blender scene."""
    if not renders:
        return []
    scene = bpy.context.scene
    results = []
    for spec in renders:
        target_mm = tuple(float(c) for c in spec["camera_target_mm"])
        loc_mm = tuple(float(c) for c in spec["camera_location_mm"])
        studio_collection = _setup_qc_studio(scene, target_mm)

        cam_data = bpy.data.cameras.new(f"QC_Cam_{spec['name']}")
        cam_data.lens = float(_get_or_default(spec, "lens_mm", 50.0))
        cam_data.clip_start = 0.001
        cam_data.clip_end = 100.0
        cam_obj = bpy.data.objects.new(f"QC_Cam_{spec['name']}", cam_data)
        studio_collection.objects.link(cam_obj)
        cam_obj.location = Vector(loc_mm) * MM
        direction = (Vector(target_mm) * MM) - cam_obj.location
        cam_obj.rotation_euler = direction.to_track_quat("-Z", "Y").to_euler()
        scene.camera = cam_obj

        samples = int(_get_or_default(spec, "samples", 32))
        width = int(_get_or_default(spec, "width", 640))
        height = int(_get_or_default(spec, "height", 480))
        engine_used, compute_device, denoiser_used = _configure_render_engine(
            scene=scene,
            engine=_get_or_default(spec, "engine", "CYCLES"),
            samples=samples,
            width=width,
            height=height,
            use_denoising=bool(_get_or_default(spec, "use_denoising", True)),
            exposure=float(_get_or_default(spec, "exposure", 0.0)),
        )

        out_path = Path(spec["output_path"])
        out_path.parent.mkdir(parents=True, exist_ok=True)
        # Avoid `#` in the Blender render staging path because Blender substitutes `#` with frame numbers.
        stage_dir = out_path.parent if "#" not in str(out_path.parent) else resolve_temp_dir("render_stage")
        tmp_png = stage_dir / f".render_{secrets.token_hex(8)}.png"
        scene.render.filepath = str(tmp_png)
        try:
            bpy.ops.render.render(write_still=True)
            if not tmp_png.is_file():
                raise RuntimeError(f"Blender render produced no PNG output at {tmp_png}")
            with tmp_png.open("rb") as handle:
                header = handle.read(8)
            if header != PNG_MAGIC_HEADER:
                raise RuntimeError(f"Render output {tmp_png} is not a valid PNG")
            os.replace(str(tmp_png), str(out_path))
        except BaseException:
            _safe_unlink(tmp_png)
            raise

        results.append(
            {
                "name": spec["name"],
                "output_path": str(out_path),
                "width": width,
                "height": height,
                "samples": samples,
                "engine_used": engine_used,
                "compute_device_used": compute_device,
                "denoiser_used": denoiser_used,
                "file_size_bytes": out_path.stat().st_size,
            }
        )
    return results


def _select_parts(objects_by_name: dict, requested_parts) -> list[tuple[str, object]]:
    """Select requested mesh objects (or all imported parts) and return (canonical_name, obj) pairs."""
    target_names = list(requested_parts) if requested_parts else sorted(objects_by_name.keys())
    bpy.ops.object.select_all(action="DESELECT")
    selected = []
    for name in target_names:
        if name not in objects_by_name:
            raise JobValidationError(f"Export references unknown imported part: {name!r}")
        obj = objects_by_name[name]
        obj.select_set(True)
        selected.append((name, obj))
    if selected:
        bpy.context.view_layer.objects.active = selected[0][1]
    return selected


def _run_glb_export(objects_by_name: dict, imported_by_name: dict, glb_config: dict) -> dict:
    """Export OwO Studio binary .glb (Y-up, modifiers applied, materials exported) and optional manifest."""
    selected = _select_parts(objects_by_name, glb_config.get("parts"))
    out_path = Path(glb_config["output_path"])
    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_glb = out_path.parent / f".{out_path.stem}.{secrets.token_hex(6)}.glb"
    try:
        res = bpy.ops.export_scene.gltf(
            filepath=str(tmp_glb),
            export_format="GLB",
            use_selection=True,
            export_yup=True,
            export_apply=True,
            export_materials="EXPORT",
        )
        if res != {"FINISHED"} or not tmp_glb.is_file():
            raise RuntimeError(f"GLB export failed for {out_path}: {res}")
        os.replace(str(tmp_glb), str(out_path))
    except BaseException:
        _safe_unlink(tmp_glb)
        raise

    manifest_path_str = glb_config.get("manifest_path")
    if manifest_path_str:
        manifest_payload = {
            "schema_version": SCHEMA_VERSION,
            "assembly": _get_or_default(glb_config, "assembly_name", "OwO Hardware Assembly"),
            "component_count": len(selected),
            "components": [
                {
                    "object_name": part_name,
                    **imported_by_name[part_name],
                }
                for (part_name, _obj) in selected
            ],
        }
        _atomic_write_json(Path(manifest_path_str), manifest_payload, private_mode=False)

    return {
        "output_path": str(out_path),
        "manifest_path": manifest_path_str,
        "component_count": len(selected),
        "file_size_bytes": out_path.stat().st_size,
    }


def _run_stl_exports(objects_by_name: dict, stl_specs: list[dict]) -> list[dict]:
    """Export mm-scaled STL handoff meshes via wm.stl_export(global_scale=1000.0)."""
    results = []
    for spec in stl_specs:
        selected = _select_parts(objects_by_name, spec.get("parts"))
        out_path = Path(spec["output_path"])
        out_path.parent.mkdir(parents=True, exist_ok=True)
        scale = float(_get_or_default(spec, "global_scale", DEFAULT_STL_EXPORT_SCALE))
        ascii_fmt = bool(_get_or_default(spec, "ascii_format", False))
        tmp_stl = out_path.parent / f".{out_path.stem}.{secrets.token_hex(6)}.stl"
        try:
            res = bpy.ops.wm.stl_export(
                filepath=str(tmp_stl),
                export_selected_objects=True,
                global_scale=scale,
                forward_axis=CANONICAL_FORWARD_AXIS,
                up_axis=CANONICAL_UP_AXIS,
                apply_modifiers=True,
                ascii_format=ascii_fmt,
            )
            if res != {"FINISHED"} or not tmp_stl.is_file():
                raise RuntimeError(f"STL export failed for {out_path}: {res}")
            os.replace(str(tmp_stl), str(out_path))
        except BaseException:
            _safe_unlink(tmp_stl)
            raise

        results.append(
            {
                "name": spec["name"],
                "output_path": str(out_path),
                "parts": [part_name for (part_name, _obj) in selected],
                "global_scale": scale,
                "file_size_bytes": out_path.stat().st_size,
            }
        )
    return results


def run_job(spec: dict) -> dict:
    """Execute a validated headless Blender verification/render/export job and write its report."""
    validate_job_spec(spec)
    bpy.ops.wm.read_factory_settings(use_empty=True)

    cad_collection = bpy.data.collections.new("Imported_CAD_Assembly")
    bpy.context.scene.collection.children.link(cad_collection)

    objects_by_name: dict = {}
    imported_by_name: dict = {}
    imported_parts: list[dict] = []

    for item in spec["inputs"]:
        name = item["name"]
        obj = import_mesh_file(
            item["path"],
            component_name=name,
            source_unit_scale=float(_get_or_default(item, "unit_scale", MM)),
            forward_axis=_get_or_default(item, "forward_axis", CANONICAL_FORWARD_AXIS),
            up_axis=_get_or_default(item, "up_axis", CANONICAL_UP_AXIS),
            step_converter_cmd=item.get("step_converter_cmd"),
            target_collection=cad_collection,
        )
        if obj is None:
            raise RuntimeError(f"Imported CAD file {item['path']} produced zero mesh objects")

        if item.get("location_mm") is not None:
            loc = item["location_mm"]
            obj.location = (float(loc[0]) * MM, float(loc[1]) * MM, float(loc[2]) * MM)
        if item.get("rotation_deg") is not None:
            rot = item["rotation_deg"]
            # glTF imports set rotation_mode='QUATERNION'; switch to 'XYZ' so rotation_euler applies.
            obj.rotation_mode = "XYZ"
            obj.rotation_euler = Euler(
                (math.radians(float(rot[0])), math.radians(float(rot[1])), math.radians(float(rot[2]))),
                "XYZ",
            )
        if not bool(_get_or_default(item, "preserve_materials", True)):
            obj.data.materials.clear()
        fallback_rgb = tuple(float(c) for c in _get_or_default(item, "fallback_color_rgb", [0.14, 0.16, 0.20]))
        _ensure_fallback_material(obj, fallback_rgb)
        objects_by_name[name] = obj

    bpy.context.view_layer.update()
    depsgraph = bpy.context.evaluated_depsgraph_get()

    matrix_config = spec.get("collision_matrix")
    collision_enabled = isinstance(matrix_config, dict) and matrix_config["enabled"]
    usbc_sweep_specs = _get_or_default(spec, "usbc_port_sweeps", [])
    need_bvh = collision_enabled or len(usbc_sweep_specs) > 0

    bvh_map: dict = {}
    for item in spec["inputs"]:
        name = item["name"]
        obj = objects_by_name[name]
        bvh_entry = _extract_world_triangulated_mesh(obj, depsgraph, build_bvh=need_bvh)
        bvh_map[name] = bvh_entry
        bbox_mm = _points_bbox_mm(bvh_entry["verts"])
        part_meta = {
            "name": name,
            "role": str(_get_or_default(item, "role", "part")),
            "source_file": str(item["path"]),
            "vertex_count": len(bvh_entry["verts"]),
            "polygon_count": len(obj.data.polygons),
            "triangle_count": len(bvh_entry["tris"]),
            "materials": [mat.name for mat in obj.data.materials if mat is not None],
            "bbox_mm": bbox_mm,
        }
        imported_by_name[name] = part_meta
        imported_parts.append(part_meta)

    datum_checks = _run_datum_checks(imported_by_name, _get_or_default(spec, "datum_checks", []))

    collision_matrix = None
    if collision_enabled:
        collision_matrix = _run_collision_matrix(bvh_map, matrix_config)

    usbc_sweeps = _run_usbc_sweeps(bvh_map, usbc_sweep_specs)

    mesh_audits = []
    audit_config = spec.get("mesh_audits")
    if isinstance(audit_config, dict) and audit_config["enabled"]:
        target_parts = _get_or_default(audit_config, "parts", sorted(objects_by_name.keys()))
        fdm_min = float(_get_or_default(audit_config, "fdm_min_wall_mm", DEFAULT_FDM_MIN_WALL_MM))
        cnc_min = float(_get_or_default(audit_config, "cnc_min_wall_mm", DEFAULT_CNC_MIN_WALL_MM))
        overhang_deg = float(_get_or_default(audit_config, "overhang_angle_deg", DEFAULT_OVERHANG_ANGLE_DEG))
        bed_tol_mm = float(
            _get_or_default(audit_config, "bed_contact_tolerance_mm", DEFAULT_BED_CONTACT_TOLERANCE_MM)
        )
        for part_name in target_parts:
            if part_name not in objects_by_name:
                raise JobValidationError(f"mesh_audits references unknown part: {part_name!r}")
            mesh_audits.append(
                _audit_single_mesh(
                    name=part_name,
                    obj=objects_by_name[part_name],
                    depsgraph=depsgraph,
                    fdm_min_wall_mm=fdm_min,
                    cnc_min_wall_mm=cnc_min,
                    overhang_angle_deg=overhang_deg,
                    bed_contact_tolerance_mm=bed_tol_mm,
                )
            )

    renders = _run_renders(_get_or_default(spec, "renders", []))

    glb_export = None
    if spec.get("glb_export") is not None:
        glb_export = _run_glb_export(objects_by_name, imported_by_name, spec["glb_export"])

    stl_exports = _run_stl_exports(objects_by_name, _get_or_default(spec, "stl_exports", []))

    require_watertight = bool(
        isinstance(audit_config, dict) and _get_or_default(audit_config, "require_watertight", True)
    )
    passed = (
        all(check["passed"] for check in datum_checks)
        and (collision_matrix is None or collision_matrix["passed"])
        and all(sweep["passed"] for sweep in usbc_sweeps)
        and (not require_watertight or all(audit["is_watertight"] for audit in mesh_audits))
    )

    report = {
        "schema_version": SCHEMA_VERSION,
        "blender_version": list(bpy.app.version),
        "blender_version_string": bpy.app.version_string,
        "passed": passed,
        "imported_parts": imported_parts,
        "datum_checks": datum_checks,
        "collision_matrix": collision_matrix,
        "usbc_sweeps": usbc_sweeps,
        "mesh_audits": mesh_audits,
        "renders": renders,
        "glb_export": glb_export,
        "stl_exports": stl_exports,
    }
    _atomic_write_json(Path(spec["report_path"]), report, private_mode=True)
    return report


def run_job_from_file(job_path: Path | str) -> dict:
    """Load, validate, and execute a JSON job manifest from disk."""
    path = Path(job_path)
    if not path.is_file():
        raise JobValidationError(f"Job manifest file not found: {path}")
    try:
        spec = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise JobValidationError(f"Failed to parse JSON job manifest {path}: {exc}") from exc
    return run_job(spec)


def _extract_cli_job_path(argv: list[str]) -> Path:
    """Extract the single job manifest path passed after `--` on Blender's CLI."""
    if "--" not in argv:
        raise JobValidationError("Missing `-- <job.json>` argument after Blender flags")
    tail = argv[argv.index("--") + 1 :]
    if len(tail) != 1:
        raise JobValidationError(f"Expected exactly 1 job manifest path after `--`, got {len(tail)}")
    return Path(tail[0])


def main() -> int:
    """CLI entrypoint for headless Blender execution (`-- <job.json>`)."""
    try:
        job_path = _extract_cli_job_path(sys.argv)
        run_job_from_file(job_path)
        return 0
    except Exception as exc:
        print(f"[headless_runner] ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

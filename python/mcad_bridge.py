#!/usr/bin/env python3
"""Stateless offline build123d / OpenCASCADE MCAD bridge for OwO CAD MCP (ADR-0014, ADR-0015).

Invoked strictly offline via:
    uv run --offline python python/mcad_bridge.py <subcommand> ...

Protocol contract:
- Emits ONLY a single valid RFC 8259 JSON object on stdout (POSIX FD 1).
- Routes all Python and native OpenCASCADE C++ stdout/stderr logs to stderr (FD 2).
- On failure, emits {"ok": false, "error_code": ..., "message": ...} on stdout and exits non-zero.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import math
import os
import pathlib
import struct
import subprocess
import sys
import tempfile
from typing import Any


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
BridgeError = _COMMON.BridgeProtocolError
JsonArgumentParser = _COMMON.JsonArgumentParser
sha256_file = _COMMON.sha256_file
reject_symlink_path = _COMMON.reject_symlink_path
run_json_cli = _COMMON.run_json_cli

#: Workspace root resolved from OWO_BOARD_WORKSPACE_ROOT or repo root (python/mcad_bridge.py).
REPO_ROOT = pathlib.Path(
    os.environ.get("OWO_BOARD_WORKSPACE_ROOT") or pathlib.Path(__file__).resolve().parents[1]
).resolve()
#: Default OpenCASCADE B-Rep clash volume threshold (mm^3).
DEFAULT_CLASH_TOLERANCE_MM3 = 1e-4
#: Default linear chordal tessellation deflection for STEP-to-GLB export (mm).
DEFAULT_LINEAR_DEFLECTION_MM = 0.01
#: Default angular tessellation deflection for STEP-to-GLB export (rad).
DEFAULT_ANGULAR_DEFLECTION_RAD = 0.1
#: Millimeter-to-meter scale factor mandated by glTF 2.0 specification.
MM_TO_METER_SCALE = 0.001
#: Binary glTF 2.0 container magic header bytes.
GLB_MAGIC_BYTES = b"glTF"
#: Binary glTF 2.0 JSON chunk type identifier ("JSON" in little-endian u32).
GLB_JSON_CHUNK_TYPE = 0x4E4F534A
#: Floating-point tolerance for fast AABB overlap pre-filtering (mm).
AABB_OVERLAP_EPS_MM = 1e-6


def _require_existing_file(path: pathlib.Path, label: str) -> pathlib.Path:
    """Resolve `path` and fail with FILE_NOT_FOUND when it is not an existing regular file."""
    resolved = path.resolve()
    if not resolved.is_file():
        raise BridgeError("FILE_NOT_FOUND", f"{label} does not exist: {resolved}")
    return resolved


def _round_vec3(values: tuple[float, float, float]) -> list[float]:
    """Round a 3D millimeter coordinate triple to 6 decimal places for deterministic JSON output."""
    return [round(float(values[0]), 6), round(float(values[1]), 6), round(float(values[2]), 6)]


def _bbox_summary(shape: Any) -> dict[str, list[float]]:
    """Extract millimeter bounding box min, max, and size vectors from a build123d shape."""
    bbox = shape.bounding_box()
    min_vec = (float(bbox.min.X), float(bbox.min.Y), float(bbox.min.Z))
    max_vec = (float(bbox.max.X), float(bbox.max.Y), float(bbox.max.Z))
    size_vec = (max_vec[0] - min_vec[0], max_vec[1] - min_vec[1], max_vec[2] - min_vec[2])
    return {
        "min_mm": _round_vec3(min_vec),
        "max_mm": _round_vec3(max_vec),
        "size_mm": _round_vec3(size_vec),
    }


def _aabbs_overlap(bbox_a: Any, bbox_b: Any, eps: float = AABB_OVERLAP_EPS_MM) -> bool:
    """Return True when two OpenCASCADE bounding boxes overlap beyond `eps` along all three axes."""
    return (
        float(bbox_a.min.X) < float(bbox_b.max.X) - eps
        and float(bbox_a.max.X) > float(bbox_b.min.X) + eps
        and float(bbox_a.min.Y) < float(bbox_b.max.Y) - eps
        and float(bbox_a.max.Y) > float(bbox_b.min.Y) + eps
        and float(bbox_a.min.Z) < float(bbox_b.max.Z) - eps
        and float(bbox_a.max.Z) > float(bbox_b.min.Z) + eps
    )


def _merge_aabb(
    current: tuple[list[float], list[float]] | None,
    candidate_min: list[float],
    candidate_max: list[float],
) -> tuple[list[float], list[float]]:
    """Expand an optional `(min_vec, max_vec)` bounding box to include `candidate_min..candidate_max`."""
    if current is None:
        return candidate_min, candidate_max
    min_vec, max_vec = current
    return (
        [min(min_vec[axis], candidate_min[axis]) for axis in range(3)],
        [max(max_vec[axis], candidate_max[axis]) for axis in range(3)],
    )


def _import_step_shape(step_path: pathlib.Path) -> Any:
    """Verify STEP readability via OpenCASCADE and import geometry via `build123d.import_step`."""
    import build123d as b3d  # type: ignore[import-not-found]
    from OCP.IFSelect import IFSelect_RetDone  # type: ignore[import-not-found]
    from OCP.STEPCAFControl import STEPCAFControl_Reader  # type: ignore[import-not-found]

    # build123d.import_step() ignores STEPCAFControl_Reader.ReadFile() errors and returns an empty
    # Compound; pre-check ReadFile() so corrupt or non-STEP files fail closed as STEP_IMPORT_FAILED.
    reader = STEPCAFControl_Reader()
    status = reader.ReadFile(str(step_path))
    if status != IFSelect_RetDone:
        raise BridgeError("STEP_IMPORT_FAILED", f"OpenCASCADE rejected STEP file '{step_path}' ({status})")

    try:
        shape = b3d.import_step(step_path)
    except Exception as exc:
        raise BridgeError("STEP_IMPORT_FAILED", f"Failed to import STEP '{step_path}': {exc}") from exc
    if shape is None:
        raise BridgeError("STEP_IMPORT_FAILED", f"OpenCASCADE returned empty geometry for '{step_path}'")
    return shape


def _collect_exported_file_record(root_dir: pathlib.Path, relpath: str) -> dict[str, Any]:
    """Build a normalized file record with resolved path, byte size, and SHA-256 digest."""
    full_path = (root_dir / relpath).resolve()
    if not full_path.is_file():
        raise BridgeError("BUILD_OUTPUT_MISSING", f"Expected build output missing: {full_path}")
    return {
        "relpath": relpath,
        "path": str(full_path),
        "bytes": full_path.stat().st_size,
        "sha256": sha256_file(full_path),
    }


def _offline_build_report(
    target: str,
    output_dir: pathlib.Path,
    file_paths: list[pathlib.Path],
) -> dict[str, Any]:
    """Build the unified `BuildMcadReport` dictionary for `--offline` fab-pack-only builds."""
    exported_files = [
        _collect_exported_file_record(output_dir, str(path.resolve().relative_to(output_dir)))
        for path in file_paths
    ]
    return {
        "ok": True,
        "command": "build",
        "target": target,
        "offline": True,
        "output_dir": str(output_dir),
        "cad_engine": "offline-pack",
        "interference_count": 0,
        "parts": [],
        "assembly_step_path": None,
        "assembly_step_sha256": None,
        "exported_files": exported_files,
    }


def _build_terminal(output_dir: pathlib.Path, offline: bool) -> dict[str, Any]:
    """Run OwO Terminal V3 MCAD builder into `output_dir` and normalize its sign-off payload."""
    terminal_dir = REPO_ROOT / "hardware" / "mcad" / "owo-terminal"
    if str(terminal_dir) not in sys.path:
        sys.path.insert(0, str(terminal_dir))
    import build_terminal_mcad as terminal_mcad  # type: ignore[import-not-found]

    output_dir.mkdir(parents=True, exist_ok=True)
    if offline:
        pack = terminal_mcad.generate_offline_manufacturing_pack(output_dir)
        return _offline_build_report(
            target="terminal",
            output_dir=output_dir,
            file_paths=[pathlib.Path(pack[key]) for key in ("fab_notes", "manifest", "report")],
        )

    signoff = terminal_mcad.build_and_export_assembly(output_dir)
    exported_relpaths: list[str] = list(signoff.get("exported_files", []))
    exported_records = [_collect_exported_file_record(output_dir, rel) for rel in exported_relpaths]
    by_part_number: dict[str, list[dict[str, Any]]] = {}
    for record in exported_records:
        for component in signoff.get("components", []):
            part_number = component["part_number"]
            if part_number in record["relpath"]:
                by_part_number.setdefault(part_number, []).append(record)

    parts: list[dict[str, Any]] = []
    for component in signoff.get("components", []):
        part_number = component["part_number"]
        matched = by_part_number.get(part_number, [])
        step_record = next((r for r in matched if r["relpath"].endswith(".step")), None)
        stl_record = next((r for r in matched if r["relpath"].endswith(".stl")), None)
        pdf_record = next((r for r in matched if r["relpath"].endswith(".pdf")), None)
        parts.append(
            {
                "part_number": part_number,
                "name": component["name"],
                "mass_g": float(component["mass_g"]),
                "volume_cm3": float(component["volume_cm3"]),
                "step_path": step_record["path"] if step_record else None,
                "step_sha256": step_record["sha256"] if step_record else None,
                "stl_path": stl_record["path"] if stl_record else None,
                "stl_sha256": stl_record["sha256"] if stl_record else None,
                "pdf_path": pdf_record["path"] if pdf_record else None,
                "pdf_sha256": pdf_record["sha256"] if pdf_record else None,
            }
        )

    assembly_record = next((r for r in exported_records if r["relpath"].endswith("Assembly.step")), None)
    return {
        "ok": True,
        "command": "build",
        "target": "terminal",
        "offline": False,
        "output_dir": str(output_dir),
        "cad_engine": f"{signoff.get('engine', 'build123d')} {signoff.get('build123d_version', '')}".strip(),
        "interference_count": int(signoff.get("interference_count", 0))
        + int(signoff.get("coupon_keeper_interference_count", 0)),
        "parts": parts,
        "assembly_step_path": assembly_record["path"] if assembly_record else None,
        "assembly_step_sha256": assembly_record["sha256"] if assembly_record else None,
        "exported_files": exported_records,
    }


def _build_pad(output_dir: pathlib.Path, offline: bool) -> dict[str, Any]:
    """Run OwO Pad 2x1 MCAD builder into `output_dir` and normalize its sign-off payload."""
    pad_dir = REPO_ROOT / "hardware" / "mcad" / "owo-pad"
    if str(pad_dir) not in sys.path:
        sys.path.insert(0, str(pad_dir))
    import build_pad_mcad as pad_mcad  # type: ignore[import-not-found]

    output_dir.mkdir(parents=True, exist_ok=True)
    if offline:
        outputs = pad_mcad.generate_manufacturing_pack(out_dir=output_dir, spec=pad_mcad.LOCKED_PAD_MCAD_SPEC)
        return _offline_build_report(
            target="pad",
            output_dir=output_dir,
            file_paths=[pathlib.Path(path) for path in outputs.values()],
        )

    signoff = pad_mcad.build_and_export_pad_cad(export_dir=output_dir, spec=pad_mcad.LOCKED_PAD_MCAD_SPEC)
    parts: list[dict[str, Any]] = []
    exported_records: list[dict[str, Any]] = []

    assembly_record = _collect_exported_file_record(output_dir, signoff["assembly_step_relpath"])
    exported_records.append(assembly_record)

    for entry in signoff.get("parts", []):
        step_record = _collect_exported_file_record(output_dir, entry["step_relpath"])
        stl_record = _collect_exported_file_record(output_dir, entry["stl_relpath"])
        pdf_record = _collect_exported_file_record(output_dir, entry["pdf_relpath"])
        exported_records.extend((step_record, stl_record, pdf_record))
        parts.append(
            {
                "part_number": entry["part_number"],
                "name": entry["name"],
                "mass_g": float(entry["mass_g"]),
                "volume_cm3": float(entry["volume_cm3"]),
                "step_path": step_record["path"],
                "step_sha256": step_record["sha256"],
                "stl_path": stl_record["path"],
                "stl_sha256": stl_record["sha256"],
                "pdf_path": pdf_record["path"],
                "pdf_sha256": pdf_record["sha256"],
            }
        )

    return {
        "ok": True,
        "command": "build",
        "target": "pad",
        "offline": False,
        "output_dir": str(output_dir),
        "cad_engine": str(signoff.get("cad_engine", "build123d")),
        "interference_count": int(signoff.get("interference_count", 0)),
        "parts": parts,
        "assembly_step_path": assembly_record["path"],
        "assembly_step_sha256": assembly_record["sha256"],
        "exported_files": exported_records,
    }


def command_build(target: str, output_dir: pathlib.Path, offline: bool) -> dict[str, Any]:
    """Build either `terminal` or `pad` MCAD artifacts into `output_dir`."""
    reject_symlink_path(output_dir, "output_dir")
    resolved_dir = output_dir.resolve()
    if target == "terminal":
        return _build_terminal(resolved_dir, offline)
    if target == "pad":
        return _build_pad(resolved_dir, offline)
    raise BridgeError("INVALID_TARGET", f"Unsupported MCAD build target: {target!r}")


def command_build_script(
    script_path: pathlib.Path,
    output_dir: pathlib.Path,
    script_args: list[str],
) -> dict[str, Any]:
    """Run a generic validated `build123d` Python script into `output_dir` via explicit argv."""
    reject_symlink_path(script_path, "script_path")
    reject_symlink_path(output_dir, "output_dir")
    resolved_script = _require_existing_file(script_path, "build123d script")
    if resolved_script.suffix.lower() != ".py":
        raise BridgeError("INVALID_SCRIPT", f"build123d script must end with .py: {resolved_script}")
    resolved_dir = output_dir.resolve()
    resolved_dir.mkdir(parents=True, exist_ok=True)

    for idx, arg in enumerate(script_args):
        if arg == "--output-dir" or arg.startswith("--output-dir="):
            raise BridgeError(
                "INVALID_ARGUMENTS",
                f"script_args[{idx}] must not override managed --output-dir flag",
            )

    env = dict(os.environ)
    env["OWO_MCAD_OUTPUT_DIR"] = str(resolved_dir)
    cmd = [sys.executable, str(resolved_script), "--output-dir", str(resolved_dir), *script_args]
    proc = subprocess.run(
        cmd,
        cwd=str(resolved_script.parent),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        if len(detail) > 2048:
            detail = detail[:2048] + "...(truncated)"
        raise BridgeError(
            "SCRIPT_EXEC_FAILED",
            f"build123d script exited with code {proc.returncode}: {detail}",
        )

    exported_records: list[dict[str, Any]] = []
    for path in sorted(resolved_dir.rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue
        relpath = path.relative_to(resolved_dir).as_posix()
        exported_records.append(_collect_exported_file_record(resolved_dir, relpath))

    cad_engine = "build123d"
    try:
        import build123d as b3d  # type: ignore[import-not-found]

        version = getattr(b3d, "__version__", "")
        if version:
            cad_engine = f"build123d {version}"
    except Exception:
        pass

    return {
        "ok": True,
        "command": "build-script",
        "script_path": str(resolved_script),
        "output_dir": str(resolved_dir),
        "cad_engine": cad_engine,
        "exported_files": exported_records,
    }


def command_inspect(step_path: pathlib.Path) -> dict[str, Any]:
    """Inspect a STEP file and report MANIFOLD_SOLID_BREP count, solid count, validity, bbox, and volume."""
    resolved = _require_existing_file(step_path, "STEP file")
    raw_bytes = resolved.read_bytes()
    step_text = raw_bytes.decode("utf-8", errors="ignore")
    manifold_count = step_text.count("MANIFOLD_SOLID_BREP")

    shape = _import_step_shape(resolved)
    solids = list(shape.solids())
    solid_count = len(solids)
    is_valid = solid_count > 0 and bool(shape.is_valid) and all(bool(solid.is_valid) for solid in solids)
    volume_mm3 = sum(abs(float(solid.volume)) for solid in solids) if solids else 0.0

    return {
        "ok": True,
        "command": "inspect",
        "step_path": str(resolved),
        "sha256": hashlib.sha256(raw_bytes).hexdigest(),
        "bytes": len(raw_bytes),
        "manifold_solid_brep_count": manifold_count,
        "solid_count": solid_count,
        "is_valid": is_valid,
        "bbox": _bbox_summary(shape),
        "volume_mm3": round(volume_mm3, 6),
    }


def _solid_pair_intersection_volume(
    solid_a: Any,
    solid_b: Any,
) -> tuple[float, tuple[list[float], list[float]] | None]:
    """Return exact OpenCASCADE B-Rep intersection volume (mm^3) and `(min_mm, max_mm)` bbox."""
    if not _aabbs_overlap(solid_a.bounding_box(), solid_b.bounding_box()):
        return 0.0, None
    try:
        common = solid_a.intersect(solid_b)
    except Exception as exc:
        raise BridgeError("BREP_INTERSECT_FAILED", f"OpenCASCADE .intersect() failed: {exc}") from exc
    if common is None:
        return 0.0, None
    common_solids = list(common.solids())
    if not common_solids:
        return 0.0, None

    volume_mm3 = sum(abs(float(solid.volume)) for solid in common_solids)
    merged_bounds: tuple[list[float], list[float]] | None = None
    for common_solid in common_solids:
        solid_bbox = common_solid.bounding_box()
        solid_min = [float(solid_bbox.min.X), float(solid_bbox.min.Y), float(solid_bbox.min.Z)]
        solid_max = [float(solid_bbox.max.X), float(solid_bbox.max.Y), float(solid_bbox.max.Z)]
        merged_bounds = _merge_aabb(merged_bounds, solid_min, solid_max)
    return volume_mm3, merged_bounds


def command_clash(step_paths: list[pathlib.Path], tolerance_mm3: float) -> dict[str, Any]:
    """Run pairwise OpenCASCADE B-Rep `.intersect()` clash checks across two or more STEP files."""
    if len(step_paths) < 2:
        raise BridgeError("INVALID_ARGUMENTS", "clash requires at least 2 STEP files")
    if not math.isfinite(tolerance_mm3) or tolerance_mm3 < 0.0:
        raise BridgeError("INVALID_ARGUMENTS", f"tolerance_mm3 must be finite and >= 0, got {tolerance_mm3}")

    loaded: list[tuple[pathlib.Path, Any, list[Any]]] = []
    for raw_path in step_paths:
        resolved = _require_existing_file(raw_path, "STEP file")
        shape = _import_step_shape(resolved)
        solids = list(shape.solids())
        if not solids:
            raise BridgeError("INVALID_STEP", f"STEP file contains zero manifold solids: {resolved}")
        loaded.append((resolved, shape, solids))

    clashes: list[dict[str, Any]] = []
    pairs_checked = 0
    for idx_a in range(len(loaded)):
        path_a, shape_a, solids_a = loaded[idx_a]
        bbox_a = shape_a.bounding_box()
        for idx_b in range(idx_a + 1, len(loaded)):
            path_b, shape_b, solids_b = loaded[idx_b]
            pairs_checked += 1
            if not _aabbs_overlap(bbox_a, shape_b.bounding_box()):
                continue

            total_overlap_mm3 = 0.0
            merged_bounds: tuple[list[float], list[float]] | None = None
            for solid_a in solids_a:
                for solid_b in solids_b:
                    vol_mm3, bounds = _solid_pair_intersection_volume(solid_a, solid_b)
                    if vol_mm3 > 0.0 and bounds is not None:
                        total_overlap_mm3 += vol_mm3
                        merged_bounds = _merge_aabb(merged_bounds, bounds[0], bounds[1])

            if total_overlap_mm3 > tolerance_mm3 and merged_bounds is not None:
                min_coords, max_coords = merged_bounds
                clashes.append(
                    {
                        "file_a": str(path_a),
                        "file_b": str(path_b),
                        "volume_mm3": round(total_overlap_mm3, 6),
                        "bbox_min_mm": _round_vec3((min_coords[0], min_coords[1], min_coords[2])),
                        "bbox_max_mm": _round_vec3((max_coords[0], max_coords[1], max_coords[2])),
                    }
                )

    return {
        "ok": True,
        "command": "clash",
        "tolerance_mm3": float(tolerance_mm3),
        "files_checked": [str(item[0]) for item in loaded],
        "pairs_checked": pairs_checked,
        "clash_count": len(clashes),
        "passed": len(clashes) == 0,
        "clashes": clashes,
    }


def _validate_glb_container(glb_bytes: bytes, output_path: pathlib.Path) -> tuple[int, int]:
    """Validate binary glTF 2.0 header and JSON chunk, returning `(mesh_count, node_count)`."""
    if len(glb_bytes) < 20 or glb_bytes[:4] != GLB_MAGIC_BYTES:
        raise BridgeError("GLB_EXPORT_INVALID", f"Exported file lacks glTF magic header: {output_path}")
    version, declared_length = struct.unpack("<II", glb_bytes[4:12])
    if version != 2 or declared_length != len(glb_bytes):
        raise BridgeError(
            "GLB_EXPORT_INVALID",
            f"Invalid GLB v2 header (version={version}, declared={declared_length}, actual={len(glb_bytes)})",
        )
    chunk_len, chunk_type = struct.unpack("<II", glb_bytes[12:20])
    if chunk_type != GLB_JSON_CHUNK_TYPE or 20 + chunk_len > len(glb_bytes):
        raise BridgeError("GLB_EXPORT_INVALID", f"Missing or truncated glTF JSON chunk in {output_path}")
    try:
        gltf_doc = json.loads(glb_bytes[20 : 20 + chunk_len].decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BridgeError("GLB_EXPORT_INVALID", f"Corrupt glTF JSON payload: {exc}") from exc
    return len(gltf_doc.get("meshes", [])), len(gltf_doc.get("nodes", []))


def command_step_to_glb(
    step_path: pathlib.Path,
    output_path: pathlib.Path,
    linear_deflection_mm: float,
    angular_deflection_rad: float,
) -> dict[str, Any]:
    """Convert a millimeter STEP file to a meter-scaled binary glTF 2.0 (`.glb`) 100% offline."""
    import build123d as b3d  # type: ignore[import-not-found]

    if not math.isfinite(linear_deflection_mm) or linear_deflection_mm <= 0.0:
        raise BridgeError(
            "INVALID_ARGUMENTS",
            f"linear_deflection must be finite and > 0, got {linear_deflection_mm}",
        )
    if not math.isfinite(angular_deflection_rad) or angular_deflection_rad <= 0.0:
        raise BridgeError(
            "INVALID_ARGUMENTS",
            f"angular_deflection must be finite and > 0, got {angular_deflection_rad}",
        )

    reject_symlink_path(output_path, "output_glb")
    resolved_step = _require_existing_file(step_path, "STEP file")
    resolved_output = output_path.resolve()
    if resolved_output == resolved_step:
        raise BridgeError("PATH_COLLISION", f"output_glb must differ from input STEP: {resolved_output}")
    resolved_output.parent.mkdir(parents=True, exist_ok=True)

    shape = _import_step_shape(resolved_step)
    if not list(shape.solids()):
        raise BridgeError("INVALID_STEP", f"STEP file contains zero manifold solids: {resolved_step}")

    fd, tmp_name = tempfile.mkstemp(prefix=".owo_glb_", suffix=".glb", dir=str(resolved_output.parent))
    os.close(fd)
    tmp_glb_path = pathlib.Path(tmp_name)
    try:
        # build123d.export_gltf(unit=Unit.MM, binary=True) applies mm->m (0.001) glTF 2.0 scaling natively.
        exported = b3d.export_gltf(
            shape,
            tmp_glb_path,
            unit=b3d.Unit.MM,
            binary=True,
            linear_deflection=linear_deflection_mm,
            angular_deflection=angular_deflection_rad,
        )
        if not exported or not tmp_glb_path.is_file():
            raise BridgeError("GLB_EXPORT_FAILED", f"build123d.export_gltf failed for {resolved_step}")

        glb_bytes = tmp_glb_path.read_bytes()
        mesh_count, node_count = _validate_glb_container(glb_bytes, resolved_output)
        os.replace(tmp_glb_path, resolved_output)
    finally:
        if tmp_glb_path.exists():
            tmp_glb_path.unlink()

    return {
        "ok": True,
        "command": "step-to-glb",
        "input_step": str(resolved_step),
        "output_glb": str(resolved_output),
        "bytes": len(glb_bytes),
        "sha256": hashlib.sha256(glb_bytes).hexdigest(),
        "scale_factor": MM_TO_METER_SCALE,
        "mesh_count": mesh_count,
        "node_count": node_count,
        "bbox": _bbox_summary(shape),
    }


def _build_argument_parser() -> JsonArgumentParser:
    """Create the CLI argument parser for all four mcad_bridge subcommands."""
    parser = JsonArgumentParser(
        prog="mcad_bridge.py",
        description="Stateless offline build123d / OpenCASCADE MCAD bridge.",
    )
    subparsers = parser.add_subparsers(dest="subcommand", required=True)

    build_parser = subparsers.add_parser("build", help="Build OwO Terminal or OwO Pad MCAD into --output-dir.")
    build_parser.add_argument("--target", choices=("terminal", "pad"), required=True)
    build_parser.add_argument("--output-dir", type=pathlib.Path, required=True)
    build_parser.add_argument("--offline", action="store_true", help="Run offline validation & fab pack only.")

    script_parser = subparsers.add_parser(
        "build-script", help="Run a generic validated build123d Python script into --output-dir."
    )
    script_parser.add_argument("--script", type=pathlib.Path, required=True)
    script_parser.add_argument("--output-dir", type=pathlib.Path, required=True)
    script_parser.add_argument("script_args", nargs="*", help="Extra arguments forwarded to the script.")

    inspect_parser = subparsers.add_parser("inspect", help="Inspect a STEP file via OpenCASCADE.")
    inspect_parser.add_argument("--step", type=pathlib.Path, required=True)

    clash_parser = subparsers.add_parser("clash", help="Run pairwise OpenCASCADE B-Rep clash check.")
    clash_parser.add_argument("--steps", type=pathlib.Path, nargs="+", required=True)
    clash_parser.add_argument("--tolerance-mm3", type=float, default=DEFAULT_CLASH_TOLERANCE_MM3)

    glb_parser = subparsers.add_parser("step-to-glb", help="Convert STEP to binary glTF 2.0 (.glb) offline.")
    glb_parser.add_argument("--step", type=pathlib.Path, required=True)
    glb_parser.add_argument("--output", type=pathlib.Path, required=True)
    glb_parser.add_argument("--linear-deflection", type=float, default=DEFAULT_LINEAR_DEFLECTION_MM)
    glb_parser.add_argument("--angular-deflection", type=float, default=DEFAULT_ANGULAR_DEFLECTION_RAD)

    return parser


def _dispatch(argv: list[str] | None) -> dict[str, Any]:
    """Parse CLI arguments and dispatch the requested MCAD bridge subcommand."""
    parser = _build_argument_parser()
    args = parser.parse_args(argv)
    if args.subcommand == "build":
        return command_build(args.target, args.output_dir, bool(args.offline))
    if args.subcommand == "build-script":
        return command_build_script(args.script, args.output_dir, list(args.script_args))
    if args.subcommand == "inspect":
        return command_inspect(args.step)
    if args.subcommand == "clash":
        return command_clash(list(args.steps), float(args.tolerance_mm3))
    if args.subcommand == "step-to-glb":
        return command_step_to_glb(
            args.step,
            args.output,
            float(args.linear_deflection),
            float(args.angular_deflection),
        )
    raise BridgeError("UNKNOWN_SUBCOMMAND", f"Unknown subcommand: {args.subcommand!r}")


def main(argv: list[str] | None = None) -> int:
    """Execute CLI with strict POSIX FD 1 JSON-only stdout protocol."""
    return int(run_json_cli(_dispatch, argv))


if __name__ == "__main__":
    raise SystemExit(main())

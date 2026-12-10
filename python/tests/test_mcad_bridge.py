"""TDD tests for the stateless offline MCAD bridge (python/mcad_bridge.py)."""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import struct
import subprocess
import sys

import build123d as b3d
import pytest


REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
BRIDGE_SCRIPT = REPO_ROOT / "python" / "mcad_bridge.py"
WORKSPACE_ROOT = pathlib.Path(os.environ.get("OWO_BOARD_WORKSPACE_ROOT") or REPO_ROOT).resolve()
TERMINAL_COUPON_STEP = (
    WORKSPACE_ROOT
    / "hardware"
    / "mcad"
    / "owo-terminal"
    / "pcbway"
    / "06-dock-test-coupon"
    / "OWO-V3-COUPON-001.step"
)


def _run_bridge(*args: str) -> tuple[int, dict[str, object], str]:
    """Invoke mcad_bridge.py via the current offline venv Python and assert JSON-only stdout."""
    proc = subprocess.run(
        [sys.executable, str(BRIDGE_SCRIPT), *args],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.stdout.strip(), f"Expected JSON on stdout, got empty stdout (stderr={proc.stderr!r})"
    payload = json.loads(proc.stdout)
    assert isinstance(payload, dict)
    return proc.returncode, payload, proc.stderr


def _export_box_step(
    path: pathlib.Path,
    size_xyz: tuple[float, float, float],
    center_xyz: tuple[float, float, float] = (0.0, 0.0, 0.0),
    label: str = "BoxPart",
) -> pathlib.Path:
    """Create a deterministic millimeter B-Rep box STEP file at `path`."""
    solid = b3d.Pos(*center_xyz) * b3d.Box(*size_xyz)
    solid.label = label
    assert b3d.export_step(solid, path)
    return path


def test_inspect_reports_exact_solid_count_bbox_and_volume(tmp_path: pathlib.Path) -> None:
    step_path = _export_box_step(tmp_path / "block.step", (20.0, 10.0, 5.0), (10.0, 5.0, 2.5))
    rc, payload, _stderr = _run_bridge("inspect", "--step", str(step_path))
    assert rc == 0
    assert payload["ok"] is True
    assert payload["command"] == "inspect"
    assert payload["manifold_solid_brep_count"] == 1
    assert payload["solid_count"] == 1
    assert payload["is_valid"] is True
    assert payload["volume_mm3"] == pytest.approx(1000.0, rel=1e-4)
    bbox = payload["bbox"]
    assert isinstance(bbox, dict)
    assert bbox["min_mm"] == pytest.approx([0.0, 0.0, 0.0], abs=1e-3)
    assert bbox["max_mm"] == pytest.approx([20.0, 10.0, 5.0], abs=1e-3)
    assert bbox["size_mm"] == pytest.approx([20.0, 10.0, 5.0], abs=1e-3)
    assert payload["sha256"] == hashlib.sha256(step_path.read_bytes()).hexdigest()


def test_inspect_missing_file_returns_structured_error_json(tmp_path: pathlib.Path) -> None:
    missing = tmp_path / "does_not_exist.step"
    rc, payload, _stderr = _run_bridge("inspect", "--step", str(missing))
    assert rc != 0
    assert payload["ok"] is False
    assert payload["error_code"] == "FILE_NOT_FOUND"
    assert isinstance(payload["message"], str) and payload["message"]


def test_clash_detects_separated_zero_and_overlapping_exact_volume(tmp_path: pathlib.Path) -> None:
    box_a = _export_box_step(tmp_path / "a.step", (10.0, 10.0, 10.0), (0.0, 0.0, 5.0), "PartA")
    box_far = _export_box_step(tmp_path / "far.step", (10.0, 10.0, 10.0), (25.0, 0.0, 5.0), "PartFar")
    box_overlap = _export_box_step(
        tmp_path / "overlap.step", (10.0, 10.0, 10.0), (8.0, 0.0, 5.0), "PartOverlap"
    )

    rc_sep, sep_payload, _ = _run_bridge("clash", "--steps", str(box_a), str(box_far))
    assert rc_sep == 0
    assert sep_payload["ok"] is True
    assert sep_payload["passed"] is True
    assert sep_payload["clash_count"] == 0
    assert sep_payload["pairs_checked"] == 1
    assert sep_payload["clashes"] == []

    rc_hit, hit_payload, _ = _run_bridge("clash", "--steps", str(box_a), str(box_overlap))
    assert rc_hit == 0
    assert hit_payload["ok"] is True
    assert hit_payload["passed"] is False
    assert hit_payload["clash_count"] == 1
    clashes = hit_payload["clashes"]
    assert isinstance(clashes, list) and len(clashes) == 1
    # Overlap region is X in [3, 5] (2 mm) x Y in [-5, 5] (10 mm) x Z in [0, 10] (10 mm) = 200 mm^3.
    assert clashes[0]["volume_mm3"] == pytest.approx(200.0, rel=1e-3)


def test_step_to_glb_converts_offline_with_gltf_magic_and_meter_scaling(
    tmp_path: pathlib.Path,
) -> None:
    step_path = _export_box_step(tmp_path / "cube.step", (40.0, 20.0, 10.0), (0.0, 0.0, 0.0), "Cube")
    glb_path = tmp_path / "cube.glb"

    rc, payload, _ = _run_bridge("step-to-glb", "--step", str(step_path), "--output", str(glb_path))
    assert rc == 0
    assert payload["ok"] is True
    assert payload["command"] == "step-to-glb"
    assert glb_path.is_file()

    glb_bytes = glb_path.read_bytes()
    assert glb_bytes[:4] == b"glTF"
    version, total_len = struct.unpack("<II", glb_bytes[4:12])
    assert version == 2
    assert total_len == len(glb_bytes)

    json_chunk_len, json_chunk_type = struct.unpack("<II", glb_bytes[12:20])
    assert json_chunk_type == 0x4E4F534A
    gltf_doc = json.loads(glb_bytes[20 : 20 + json_chunk_len].decode("utf-8"))
    assert gltf_doc["asset"]["version"] == "2.0"

    position_max_coords = [
        max(abs(v) for v in acc["max"] + acc["min"])
        for acc in gltf_doc.get("accessors", [])
        if acc.get("type") == "VEC3" and "max" in acc and "min" in acc
    ]
    assert position_max_coords
    # 40 mm box centered at origin has half-extent 20 mm = 0.020 m in glTF meters.
    assert max(position_max_coords) == pytest.approx(0.02, rel=1e-3)
    assert payload["scale_factor"] == pytest.approx(0.001, rel=1e-9)
    assert payload["sha256"] == hashlib.sha256(glb_bytes).hexdigest()


def test_inspect_and_step_to_glb_work_on_real_terminal_coupon_step(tmp_path: pathlib.Path) -> None:
    if not TERMINAL_COUPON_STEP.is_file():
        pytest.skip("Set OWO_BOARD_WORKSPACE_ROOT to a hardware workspace containing OWO-V3-COUPON-001.step")
    rc_i, inspect_payload, _ = _run_bridge("inspect", "--step", str(TERMINAL_COUPON_STEP))
    assert rc_i == 0
    assert inspect_payload["solid_count"] >= 1
    assert inspect_payload["manifold_solid_brep_count"] >= 1
    assert inspect_payload["is_valid"] is True

    glb_out = tmp_path / "coupon.glb"
    rc_g, glb_payload, _ = _run_bridge(
        "step-to-glb", "--step", str(TERMINAL_COUPON_STEP), "--output", str(glb_out)
    )
    assert rc_g == 0
    assert glb_payload["ok"] is True
    assert glb_out.read_bytes()[:4] == b"glTF"


def test_build_subcommand_pad_offline_outputs_isolated_json(tmp_path: pathlib.Path) -> None:
    if not (WORKSPACE_ROOT / "hardware" / "mcad" / "owo-pad").is_dir():
        pytest.skip("Set OWO_BOARD_WORKSPACE_ROOT to a hardware workspace containing hardware/mcad/owo-pad")
    out_dir = tmp_path / "pad-offline-out"
    rc, payload, _ = _run_bridge("build", "--target", "pad", "--output-dir", str(out_dir), "--offline")
    assert rc == 0
    assert payload["ok"] is True
    assert payload["command"] == "build"
    assert payload["target"] == "pad"
    assert payload["offline"] is True
    assert (out_dir / "FAB-NOTES-CNC.txt").is_file()
    assert (out_dir / "mcad-manifest.json").is_file()
    assert len(payload["exported_files"]) >= 3


def test_build_subcommand_terminal_offline_outputs_isolated_json(tmp_path: pathlib.Path) -> None:
    if not (WORKSPACE_ROOT / "hardware" / "mcad" / "owo-terminal").is_dir():
        pytest.skip("Set OWO_BOARD_WORKSPACE_ROOT to a hardware workspace containing hardware/mcad/owo-terminal")
    out_dir = tmp_path / "terminal-offline-out"
    rc, payload, _ = _run_bridge("build", "--target", "terminal", "--output-dir", str(out_dir), "--offline")
    assert rc == 0
    assert payload["ok"] is True
    assert payload["command"] == "build"
    assert payload["target"] == "terminal"
    assert payload["offline"] is True
    assert (out_dir / "mcad-verification-report.md").is_file()
    assert len(payload["exported_files"]) >= 3


def test_inspect_corrupt_non_step_file_returns_clean_json_error_without_fd1_leak(
    tmp_path: pathlib.Path,
) -> None:
    corrupt_path = tmp_path / "not_a_step.step"
    corrupt_path.write_text("# Definitely not ISO-10303-21 STEP data\n", encoding="utf-8")
    rc, payload, _stderr = _run_bridge("inspect", "--step", str(corrupt_path))
    assert rc != 0
    assert payload["ok"] is False
    assert payload["error_code"] == "STEP_IMPORT_FAILED"


def test_clash_and_step_to_glb_reject_non_finite_floats_and_path_collision(
    tmp_path: pathlib.Path,
) -> None:
    box_a = _export_box_step(tmp_path / "a.step", (10.0, 10.0, 10.0), (0.0, 0.0, 5.0), "PartA")
    box_b = _export_box_step(tmp_path / "b.step", (10.0, 10.0, 10.0), (5.0, 0.0, 5.0), "PartB")

    for bad_tol in ("nan", "inf", "-0.1"):
        rc, payload, _ = _run_bridge("clash", "--steps", str(box_a), str(box_b), "--tolerance-mm3", bad_tol)
        assert rc != 0
        assert payload["ok"] is False
        assert payload["error_code"] == "INVALID_ARGUMENTS"

    rc_col, col_payload, _ = _run_bridge("step-to-glb", "--step", str(box_a), "--output", str(box_a))
    assert rc_col != 0
    assert col_payload["ok"] is False
    assert col_payload["error_code"] == "PATH_COLLISION"

    rc_nan, nan_payload, _ = _run_bridge(
        "step-to-glb",
        "--step",
        str(box_a),
        "--output",
        str(tmp_path / "bad.glb"),
        "--linear-deflection",
        "nan",
    )
    assert rc_nan != 0
    assert nan_payload["ok"] is False
    assert nan_payload["error_code"] == "INVALID_ARGUMENTS"


def test_build_script_runs_generic_python_script_and_rejects_symlinks_and_non_py(
    tmp_path: pathlib.Path,
) -> None:
    script = tmp_path / "custom_part.py"
    script.write_text(
        "import argparse, pathlib\n"
        "p = argparse.ArgumentParser()\n"
        "p.add_argument('--output-dir', required=True)\n"
        "p.add_argument('--tag', default='v1')\n"
        "a = p.parse_args()\n"
        "out = pathlib.Path(a.output_dir) / f'part_{a.tag}.txt'\n"
        "out.write_text('hello-mcad', encoding='utf-8')\n"
        "print('noisy script stdout must not break JSON envelope')\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    rc, payload, _ = _run_bridge(
        "build-script",
        "--script",
        str(script),
        "--output-dir",
        str(out_dir),
        "--",
        "--tag",
        "rev2",
    )
    assert rc == 0
    assert payload["ok"] is True
    assert payload["command"] == "build-script"
    assert len(payload["exported_files"]) == 1
    assert payload["exported_files"][0]["relpath"] == "part_rev2.txt"

    # Non-.py script must fail closed.
    bad_ext = tmp_path / "not_python.sh"
    bad_ext.write_text("#!/bin/sh\necho hi\n", encoding="utf-8")
    rc_ext, ext_payload, _ = _run_bridge(
        "build-script", "--script", str(bad_ext), "--output-dir", str(out_dir)
    )
    assert rc_ext != 0
    assert ext_payload["ok"] is False
    assert ext_payload["error_code"] == "INVALID_SCRIPT"

    # Symlink script must fail closed.
    link_script = tmp_path / "link.py"
    link_script.symlink_to(script)
    rc_link, link_payload, _ = _run_bridge(
        "build-script", "--script", str(link_script), "--output-dir", str(out_dir)
    )
    assert rc_link != 0
    assert link_payload["ok"] is False
    assert link_payload["error_code"] == "SYMLINK_REJECTED"

    # Overriding --output-dir via script_args must fail closed.
    for bad_args in (["--output-dir", str(tmp_path / "evil")], [f"--output-dir={tmp_path / 'evil'}"]):
        rc_bad, bad_payload, _ = _run_bridge(
            "build-script", "--script", str(script), "--output-dir", str(out_dir), "--", *bad_args
        )
        assert rc_bad != 0
        assert bad_payload["ok"] is False
        assert bad_payload["error_code"] == "INVALID_ARGUMENTS"

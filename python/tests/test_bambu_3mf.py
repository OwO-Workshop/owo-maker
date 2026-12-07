"""TDD tests for the zero-GUI Tier 1 + Tier 2 Bambu Lab .3mf packager (bambu_3mf.py)."""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import subprocess
import sys
import xml.etree.ElementTree as ET
import zipfile

import build123d as b3d
import pytest


REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
PYTHON_DIR = REPO_ROOT / "python"
BAMBU_SCRIPT = PYTHON_DIR / "bambu_3mf.py"
WORKSPACE_ROOT = pathlib.Path(os.environ.get("OWO_BOARD_WORKSPACE_ROOT") or REPO_ROOT).resolve()
GATE1_TERMINAL_COUPON = (
    WORKSPACE_ROOT
    / "hardware"
    / "mcad"
    / "owo-terminal"
    / "pcbway"
    / "06-dock-test-coupon"
    / "OWO-V3-COUPON-001.step"
)

THREE_MF_NS = {"m": "http://schemas.microsoft.com/3dmanufacturing/core/2015/02"}


def _run_bambu(*args: str) -> tuple[int, dict[str, object], str]:
    """Invoke bambu_3mf.py via the offline venv Python and verify strictly JSON stdout."""
    proc = subprocess.run(
        [sys.executable, str(BAMBU_SCRIPT), *args],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.stdout.strip(), f"Expected JSON on stdout, got empty stdout (stderr={proc.stderr!r})"
    payload = json.loads(proc.stdout)
    assert isinstance(payload, dict)
    return proc.returncode, payload, proc.stderr


def _export_elevated_box_step(
    path: pathlib.Path,
    size_xyz: tuple[float, float, float],
    z_min_mm: float,
    label: str,
) -> pathlib.Path:
    """Export a box STEP whose bottom face sits at `z_min_mm` (non-zero to test auto bed-drop)."""
    dx, dy, dz = size_xyz
    solid = b3d.Pos(0.0, 0.0, z_min_mm + 0.5 * dz) * b3d.Box(dx, dy, dz)
    solid.label = label
    assert b3d.export_step(solid, path)
    return path


def _assert_no_xy_overlap(parts: list[dict[str, object]], margin_mm: float) -> None:
    """Assert every pair of placed parts is separated in X or Y by at least `margin_mm`."""
    eps = 1e-3
    for i in range(len(parts)):
        a = parts[i]["bbox_mm"]
        assert isinstance(a, dict)
        ax0, ay0 = a["min"][0], a["min"][1]
        ax1, ay1 = a["max"][0], a["max"][1]
        for j in range(i + 1, len(parts)):
            b = parts[j]["bbox_mm"]
            assert isinstance(b, dict)
            bx0, by0 = b["min"][0], b["min"][1]
            bx1, by1 = b["max"][0], b["max"][1]
            separated_x = (ax1 + margin_mm - eps <= bx0) or (bx1 + margin_mm - eps <= ax0)
            separated_y = (ay1 + margin_mm - eps <= by0) or (by1 + margin_mm - eps <= ay0)
            assert separated_x or separated_y, (
                f"XY overlap or insufficient margin ({margin_mm} mm) between "
                f"{parts[i]['name']} ({a}) and {parts[j]['name']} ({b})"
            )


def test_bambu_3mf_packs_parts_bed_dropped_with_ams_metadata_and_paired_step(
    tmp_path: pathlib.Path,
) -> None:
    part_a = _export_elevated_box_step(tmp_path / "part_a.step", (40.0, 30.0, 12.0), 15.0, "Alpha")
    part_b = _export_elevated_box_step(tmp_path / "part_b.step", (50.0, 25.0, 8.0), -7.5, "Beta")
    out_3mf = tmp_path / "custom-plate.3mf"
    out_step = tmp_path / "custom-plate.step"

    rc, payload, _ = _run_bambu(
        "--part",
        f"{part_a}:name=AlphaPart:extruder=1",
        "--part",
        f"{part_b}:name=BetaPart:extruder=3",
        "--bed",
        "180x180",
        "--margin-mm",
        "6.0",
        "--output-3mf",
        str(out_3mf),
        "--output-step",
        str(out_step),
    )
    assert rc == 0
    assert payload["ok"] is True
    assert out_3mf.is_file()
    assert out_step.is_file()
    assert payload["bed_mm"] == [180.0, 180.0]
    assert payload["margin_mm"] == pytest.approx(6.0)
    assert payload["sha256_3mf"] == hashlib.sha256(out_3mf.read_bytes()).hexdigest()
    assert payload["sha256_step"] == hashlib.sha256(out_step.read_bytes()).hexdigest()

    parts = payload["parts"]
    assert isinstance(parts, list) and len(parts) == 2
    for part in parts:
        assert abs(part["min_z_mm"]) <= 1e-4
        bbox = part["bbox_mm"]
        assert bbox["min"][0] >= 6.0 - 1e-3
        assert bbox["min"][1] >= 6.0 - 1e-3
        assert bbox["max"][0] <= 180.0 - 6.0 + 1e-3
        assert bbox["max"][1] <= 180.0 - 6.0 + 1e-3
    _assert_no_xy_overlap(parts, margin_mm=6.0)

    with zipfile.ZipFile(out_3mf, "r") as zf:
        names = set(zf.namelist())
        assert "3D/3dmodel.model" in names
        assert "Metadata/model_settings.config" in names

        model_root = ET.fromstring(zf.read("3D/3dmodel.model"))
        assert model_root.attrib.get("unit") == "millimeter"
        build_items = model_root.findall(".//m:build/m:item", THREE_MF_NS)
        assert len(build_items) == 2

        vertex_zs = [
            float(v.attrib["z"]) for v in model_root.findall(".//m:vertex", THREE_MF_NS)
        ]
        assert vertex_zs
        assert min(vertex_zs) == pytest.approx(0.0, abs=1e-4)

        settings_root = ET.fromstring(zf.read("Metadata/model_settings.config"))
        obj_meta = {}
        for obj_el in settings_root.findall("object"):
            meta_map = {
                m.attrib["key"]: m.attrib["value"] for m in obj_el.findall("metadata")
            }
            obj_meta[meta_map["name"]] = (obj_el.attrib["id"], meta_map["extruder"])
        assert obj_meta["AlphaPart"][1] == "1"
        assert obj_meta["BetaPart"][1] == "3"
        build_object_ids = {item.attrib["objectid"] for item in build_items}
        assert {entry[0] for entry in obj_meta.values()} == build_object_ids

    imported = b3d.import_step(out_step)
    solids = imported.solids()
    assert len(solids) == 2
    assert abs(imported.bounding_box().min.Z) <= 1e-3


def test_bambu_3mf_rejects_plate_overflow_with_structured_error(tmp_path: pathlib.Path) -> None:
    huge_a = _export_elevated_box_step(tmp_path / "huge_a.step", (120.0, 120.0, 10.0), 0.0, "HugeA")
    huge_b = _export_elevated_box_step(tmp_path / "huge_b.step", (120.0, 120.0, 10.0), 0.0, "HugeB")
    out_3mf = tmp_path / "overflow.3mf"

    rc, payload, _ = _run_bambu(
        "--part",
        f"{huge_a}:name=HugeA:extruder=1",
        "--part",
        f"{huge_b}:name=HugeB:extruder=2",
        "--bed",
        "180x180",
        "--margin-mm",
        "4.0",
        "--output-3mf",
        str(out_3mf),
    )
    assert rc != 0
    assert payload["ok"] is False
    assert payload["error_code"] == "PLATE_OVERFLOW"
    assert not out_3mf.exists()


def test_bambu_3mf_rejects_invalid_ams_slot_and_small_margin(tmp_path: pathlib.Path) -> None:
    part = _export_elevated_box_step(tmp_path / "p.step", (20.0, 20.0, 5.0), 0.0, "Small")
    out_3mf = tmp_path / "bad.3mf"

    for invalid_slot in ("0", "5"):
        rc_slot, payload_slot, _ = _run_bambu(
            "--part",
            f"{part}:name=Small:extruder={invalid_slot}",
            "--output-3mf",
            str(out_3mf),
        )
        assert rc_slot != 0
        assert payload_slot["ok"] is False
        assert payload_slot["error_code"] == "INVALID_EXTRUDER"

    valid_slot_3mf = tmp_path / "slot4.3mf"
    rc_four, payload_four, _ = _run_bambu(
        "--part",
        f"{part}:name=SlotFour:extruder=4",
        "--output-3mf",
        str(valid_slot_3mf),
    )
    assert rc_four == 0
    assert payload_four["ok"] is True
    assert payload_four["parts"][0]["extruder"] == 4

    for invalid_margin in ("2.0", "nan", "inf"):
        rc_margin, payload_margin, _ = _run_bambu(
            "--part",
            f"{part}:name=Small:extruder=1",
            "--margin-mm",
            invalid_margin,
            "--output-3mf",
            str(out_3mf),
        )
        assert rc_margin != 0
        assert payload_margin["ok"] is False
        assert payload_margin["error_code"] == "INVALID_MARGIN"

    rc_col, payload_col, _ = _run_bambu(
        "--part",
        f"{part}:name=Small:extruder=1",
        "--output-3mf",
        str(out_3mf),
        "--output-step",
        str(out_3mf),
    )
    assert rc_col != 0
    assert payload_col["ok"] is False
    assert payload_col["error_code"] == "PATH_COLLISION"


def test_bambu_3mf_gate1_coupon_plate_preset_packs_both_coupons(tmp_path: pathlib.Path) -> None:
    if not GATE1_TERMINAL_COUPON.is_file():
        pytest.skip("Set OWO_BOARD_WORKSPACE_ROOT to a hardware workspace containing Gate 1 coupon STEPs")
    out_3mf = tmp_path / "gate1-coupons.3mf"
    out_step = tmp_path / "gate1-coupons.step"

    rc, payload, _ = _run_bambu(
        "--preset",
        "gate1-coupon-plate",
        "--bed",
        "256x256",
        "--output-3mf",
        str(out_3mf),
        "--output-step",
        str(out_step),
    )
    assert rc == 0
    assert payload["ok"] is True
    assert payload["preset"] == "gate1-coupon-plate"
    assert out_3mf.is_file()
    assert out_step.is_file()

    parts = payload["parts"]
    assert isinstance(parts, list) and len(parts) == 2
    part_names = {p["name"] for p in parts}
    assert part_names == {"OWO-V3-COUPON-001", "OWO-PAD-COUPON-001"}
    for part in parts:
        assert abs(part["min_z_mm"]) <= 1e-4
        assert 1 <= part["extruder"] <= 4
    _assert_no_xy_overlap(parts, margin_mm=4.0)

    with zipfile.ZipFile(out_3mf, "r") as zf:
        settings_xml = zf.read("Metadata/model_settings.config").decode("utf-8")
        assert "OWO-V3-COUPON-001" in settings_xml
        assert "OWO-PAD-COUPON-001" in settings_xml
        model_xml = zf.read("3D/3dmodel.model").decode("utf-8")
        assert 'unit="millimeter"' in model_xml


def test_python_plate_overflow_error_class_exported() -> None:
    if str(PYTHON_DIR) not in sys.path:
        sys.path.insert(0, str(PYTHON_DIR))
    import bambu_3mf  # type: ignore[import-not-found]

    with pytest.raises(bambu_3mf.PlateOverflowError):
        bambu_3mf.pack_rectangles_2d(
            [("Oversized", 250.0, 250.0)],
            bed_width_mm=256.0,
            bed_depth_mm=256.0,
            margin_mm=4.0,
        )

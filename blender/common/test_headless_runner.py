#!/usr/bin/env python3
"""Headless Blender 5.2 LTS TDD test suite for unified CAD bridge & batched runner (#84).

Verifies:
  1. Unified CAD import bridge (common/cad_import_bridge.py):
     - Canonical forward_axis="Y", up_axis="Z" and mm->m scaling without 180-deg Z flip
     - Unified PAD_*/TERM_* alias lookup
     - Clean orphan datablock purge on multi-body & glTF imports
     - .step without offline converter raises CadImportError (zero online PyPI converters)
     - .step with injected offline step_converter_cmd succeeds cleanly
  2. Batched one-shot headless runner (common/headless_runner.py):
     - Batched CAD ingestion (.obj/.stl/.glb with preserved materials) + datum drift checks
     - Triangulated BVHTree.FromPolygons collision & clearance matrix + intentional-touch allowlist
     - Negative case: overlapping meshes fail BVH collision check
     - Synthetic 12.5 x 7.0 x 18.0 mm USB-C overmold plug sweep (clear vs obstructed)
     - bmesh manifold audit (watertight positive volume vs non-manifold open mesh)
     - BVHTree inward-normal wall thickness (0.50 mm fails FDM & CNC; 1.00 mm passes FDM & fails CNC)
     - > 45 deg downward overhang area measurement (mm^2)
     - Cycles Metal + OIDN macro QC PNG render (and BLENDER_EEVEE preview engine)
     - OwO Studio .glb + components_manifest.json export
     - mm-scaled STL handoff (global_scale=1000.0) with exact re-imported bbox verification
     - Atomic 0o600 report output and strict schema validation (fail-closed)

Run headlessly inside Blender 5.2.1 LTS:
  /Applications/Blender.app/Contents/MacOS/Blender --background --factory-startup \
    --offline-mode --disable-autoexec -noaudio --python-exit-code 1 \
    --python hardware/blender/common/test_headless_runner.py
"""

from __future__ import annotations

import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path

import bmesh
import bpy
from mathutils import Vector

COMMON_DIR = Path(__file__).resolve().parent
BLENDER_DIR = COMMON_DIR.parent
if str(BLENDER_DIR) not in sys.path:
    sys.path.insert(0, str(BLENDER_DIR))

from common.cad_import_bridge import (  # noqa: E402
    CadImportBridge,
    CadImportError,
    resolve_temp_dir,
)
from common.headless_runner import (  # noqa: E402
    SCHEMA_VERSION,
    JobValidationError,
    run_job_from_file,
    validate_job_spec,
)


def _write_box_obj_mm(
    path: Path,
    min_xyz: tuple[float, float, float],
    max_xyz: tuple[float, float, float],
    open_top: bool = False,
) -> Path:
    """Write a clean right-handed outward-wound box .obj fixture in millimeters."""
    x0, y0, z0 = min_xyz
    x1, y1, z1 = max_xyz
    lines = [
        "# Synthetic box fixture (mm, Z-up, +Y rearward)",
        f"v {x0} {y0} {z0}",
        f"v {x1} {y0} {z0}",
        f"v {x1} {y1} {z0}",
        f"v {x0} {y1} {z0}",
        f"v {x0} {y0} {z1}",
        f"v {x1} {y0} {z1}",
        f"v {x1} {y1} {z1}",
        f"v {x0} {y1} {z1}",
        "f 1 4 3 2",  # -Z bottom
        "f 1 2 6 5",  # -Y front
        "f 2 3 7 6",  # +X right
        "f 3 4 8 7",  # +Y rear
        "f 4 1 5 8",  # -X left
    ]
    if not open_top:
        lines.append("f 5 6 7 8")  # +Z top
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def _export_textured_glb_fixture(path: Path, min_xyz_mm, max_xyz_mm, name="PCB_Fixture") -> Path:
    """Create a multi-material binary .glb fixture in Blender meters mimicking KiCad PCB export."""
    bpy.ops.wm.read_factory_settings(use_empty=True)
    x0, y0, z0 = (c * 0.001 for c in min_xyz_mm)
    x1, y1, z1 = (c * 0.001 for c in max_xyz_mm)

    bm = bmesh.new()
    verts = [
        bm.verts.new((x0, y0, z0)),
        bm.verts.new((x1, y0, z0)),
        bm.verts.new((x1, y1, z0)),
        bm.verts.new((x0, y1, z0)),
        bm.verts.new((x0, y0, z1)),
        bm.verts.new((x1, y0, z1)),
        bm.verts.new((x1, y1, z1)),
        bm.verts.new((x0, y1, z1)),
    ]
    faces = [
        bm.faces.new((verts[0], verts[3], verts[2], verts[1])),
        bm.faces.new((verts[4], verts[5], verts[6], verts[7])),
        bm.faces.new((verts[0], verts[1], verts[5], verts[4])),
        bm.faces.new((verts[1], verts[2], verts[6], verts[5])),
        bm.faces.new((verts[2], verts[3], verts[7], verts[6])),
        bm.faces.new((verts[3], verts[0], verts[4], verts[7])),
    ]
    faces[1].material_index = 1
    bmesh.ops.recalc_face_normals(bm, faces=bm.faces)
    mesh = bpy.data.meshes.new(name)
    bm.to_mesh(mesh)
    bm.free()

    mat_mask = bpy.data.materials.new("MatteBlack_Soldermask")
    mat_mask.node_tree.nodes["Principled BSDF"].inputs["Base Color"].default_value = (0.02, 0.02, 0.025, 1.0)
    mat_gold = bpy.data.materials.new("ENIG_Immersion_Gold")
    mat_gold.node_tree.nodes["Principled BSDF"].inputs["Base Color"].default_value = (0.95, 0.72, 0.22, 1.0)
    mat_gold.node_tree.nodes["Principled BSDF"].inputs["Metallic"].default_value = 1.0
    mesh.materials.append(mat_mask)
    mesh.materials.append(mat_gold)

    obj = bpy.data.objects.new(name, mesh)
    bpy.context.scene.collection.objects.link(obj)
    bpy.ops.object.select_all(action="DESELECT")
    obj.select_set(True)
    result = bpy.ops.export_scene.gltf(
        filepath=str(path),
        export_format="GLB",
        use_selection=True,
        export_yup=True,
        export_apply=True,
        export_materials="EXPORT",
    )
    if result != {"FINISHED"}:
        raise RuntimeError(f"Failed to write GLB fixture {path}: {result}")
    bpy.ops.wm.read_factory_settings(use_empty=True)
    return path


def _write_l_bracket_overhang_obj_mm(path: Path) -> Path:
    """Write a watertight inverted-L bracket with a known 10 x 10 mm horizontal overhang at Z=10 mm.

    Footprint:
      - Vertical pillar: X in [0, 10], Y in [0, 10], Z in [0, 15]
      - Cantilever arm:  X in [10, 20], Y in [0, 10], Z in [10, 15]
    The underside of the cantilever arm at Z=10 mm is a 10 x 10 mm = 100.0 mm^2 horizontal
    downward-facing overhang (> 45 deg from vertical, elevated above Z=0 bed).
    """
    bpy.ops.wm.read_factory_settings(use_empty=True)
    bm = bmesh.new()
    # Build 2D L-profile in XZ plane, extrude along Y from 0 to 10 mm
    profile_xz = [
        (0.0, 0.0),
        (10.0, 0.0),
        (10.0, 10.0),
        (20.0, 10.0),
        (20.0, 15.0),
        (0.0, 15.0),
    ]
    front_verts = [bm.verts.new((x, 0.0, z)) for (x, z) in profile_xz]
    back_verts = [bm.verts.new((x, 10.0, z)) for (x, z) in profile_xz]
    bm.faces.new(front_verts)
    bm.faces.new(list(reversed(back_verts)))
    count = len(profile_xz)
    for idx in range(count):
        nxt = (idx + 1) % count
        bm.faces.new((front_verts[idx], front_verts[nxt], back_verts[nxt], back_verts[idx]))
    bmesh.ops.recalc_face_normals(bm, faces=bm.faces)
    bmesh.ops.triangulate(bm, faces=bm.faces)
    bm.verts.index_update()
    lines = ["# Watertight L-bracket overhang fixture (mm)"]
    for vert in bm.verts:
        lines.append(f"v {vert.co.x:.6f} {vert.co.y:.6f} {vert.co.z:.6f}")
    for face in bm.faces:
        indices = " ".join(str(v.index + 1) for v in face.verts)
        lines.append(f"f {indices}")
    bm.free()
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


class UnifiedCadBridgeAndRunnerTests(unittest.TestCase):
    """TDD verification suite for hardware/blender/common/ (#84)."""

    def setUp(self):
        bpy.ops.wm.read_factory_settings(use_empty=True)

    def test_step_without_offline_converter_raises_cad_import_error(self):
        tmp_root = resolve_temp_dir("test_headless_runner")
        with tempfile.TemporaryDirectory(dir=str(tmp_root), prefix="step_fail_") as tmp_dir:
            tmp = Path(tmp_dir)
            (tmp / "Test_Part.step").write_text("ISO-10303-21;\nEND-ISO-10303-21;\n", encoding="utf-8")
            bridge = CadImportBridge(export_dir=tmp, require_export_dir=True)
            coll = bpy.data.collections.new("Test_Step")
            bpy.context.scene.collection.children.link(coll)
            with self.assertRaises(CadImportError) as ctx:
                bridge.try_import_component("Test_Part", coll)
            self.assertIn("step_converter_cmd", str(ctx.exception))

    def test_step_with_injected_offline_converter_succeeds(self):
        tmp_root = resolve_temp_dir("test_headless_runner")
        with tempfile.TemporaryDirectory(dir=str(tmp_root), prefix="step_ok_") as tmp_dir:
            tmp = Path(tmp_dir)
            sample_glb = _export_textured_glb_fixture(tmp / "prebaked.glb", (0.0, 0.0, 0.0), (10.0, 10.0, 5.0))
            step_file = tmp / "Converted_Part.step"
            step_file.write_text("ISO-10303-21;\nEND-ISO-10303-21;\n", encoding="utf-8")
            converter = tmp / "fake_step_to_glb.py"
            converter.write_text(
                "import shutil, sys\n"
                f"shutil.copyfile({str(sample_glb)!r}, sys.argv[2])\n",
                encoding="utf-8",
            )

            bridge = CadImportBridge(
                export_dir=tmp,
                step_converter_cmd=[sys.executable, str(converter)],
                require_export_dir=True,
            )
            coll = bpy.data.collections.new("Test_Step_Ok")
            bpy.context.scene.collection.children.link(coll)
            obj, meta = bridge.try_import_component("Converted_Part", coll)
            self.assertIsNotNone(obj)
            self.assertEqual(meta["geometry_source"], "cad_import")
            self.assertGreater(len(obj.data.polygons), 0)

    def test_batched_happy_path_bvh_manifold_render_glb_and_mm_stl(self):
        tmp_root = resolve_temp_dir("test_headless_runner")
        with tempfile.TemporaryDirectory(dir=str(tmp_root), prefix="batched_ok_") as tmp_dir:
            tmp = Path(tmp_dir)
            # Part A: watertight asymmetric 20x25x15 mm block on desk Z in [0, 15]
            part_a = _write_box_obj_mm(tmp / "Housing_Block.obj", (-10.0, 0.0, 0.0), (10.0, 25.0, 15.0))
            # Part B: touching diffuser slab (allowed touch at Y=0..25, X=10..14)
            part_b = _write_box_obj_mm(tmp / "Touch_Mate.obj", (10.0, 0.0, 0.0), (14.0, 25.0, 15.0))
            # Part C: KiCad-like multi-material GLB separated by exactly 5.0 mm along +Y
            part_c = _export_textured_glb_fixture(
                tmp / "Board_Assembly.glb", (-10.0, 30.0, 5.0), (10.0, 40.0, 6.6), name="Board_Assembly"
            )

            report_path = tmp / "report.json"
            render_png = tmp / "macro_qc.png"
            glb_out = tmp / "digital_twin.glb"
            manifest_out = tmp / "components_manifest.json"
            stl_out = tmp / "housing_mm.stl"

            job = {
                "schema_version": SCHEMA_VERSION,
                "report_path": str(report_path),
                "inputs": [
                    {"name": "Housing_Block", "path": str(part_a), "role": "enclosure"},
                    {"name": "Touch_Mate", "path": str(part_b), "role": "diffuser"},
                    {
                        "name": "Board_Assembly",
                        "path": str(part_c),
                        "role": "pcb",
                        "preserve_materials": True,
                    },
                ],
                "datum_checks": [
                    {
                        "name": "Housing_Block",
                        "expected_size_mm": [20.0, 25.0, 15.0],
                        "expected_min_mm": [-10.0, 0.0, 0.0],
                        "tolerance_mm": 0.05,
                    }
                ],
                "collision_matrix": {
                    "enabled": True,
                    "intentional_touch_allowlist": [["Housing_Block", "Touch_Mate"]],
                },
                "usbc_port_sweeps": [
                    {
                        "name": "Rear_USBC_Clear",
                        "origin_mm": [0.0, 25.1, 10.5],
                        "axis": [0.0, 1.0, 0.0],
                        "width_mm": 12.5,
                        "height_mm": 7.0,
                        "length_mm": 4.0,
                    }
                ],
                "mesh_audits": {
                    "enabled": True,
                    "parts": ["Housing_Block"],
                    "fdm_min_wall_mm": 0.80,
                    "cnc_min_wall_mm": 1.35,
                    "overhang_angle_deg": 45.0,
                },
                "renders": [
                    {
                        "name": "Macro_QC_Hero",
                        "output_path": str(render_png),
                        "camera_location_mm": [-60.0, -55.0, 48.0],
                        "camera_target_mm": [0.0, 12.0, 10.0],
                        "width": 160,
                        "height": 120,
                        "samples": 4,
                        "engine": "CYCLES",
                        "use_denoising": True,
                    }
                ],
                "glb_export": {
                    "output_path": str(glb_out),
                    "manifest_path": str(manifest_out),
                    "assembly_name": "OwO Batched Test Assembly",
                },
                "stl_exports": [
                    {
                        "name": "Housing_STL_MM",
                        "output_path": str(stl_out),
                        "parts": ["Housing_Block"],
                        "global_scale": 1000.0,
                    }
                ],
            }
            job_path = tmp / "job.json"
            job_path.write_text(json.dumps(job, indent=2), encoding="utf-8")

            report = run_job_from_file(job_path)
            self.assertTrue(report["passed"], f"Expected batched happy path to pass: {json.dumps(report, indent=2)}")
            self.assertTrue(report_path.is_file())
            self.assertEqual(stat.S_IMODE(report_path.stat().st_mode), 0o600)

            # Verify preserved KiCad GLB materials
            board_part = next(p for p in report["imported_parts"] if p["name"] == "Board_Assembly")
            self.assertGreaterEqual(len(board_part["materials"]), 2)

            # Verify collision matrix clearances
            cm = report["collision_matrix"]
            self.assertTrue(cm["passed"])
            self.assertEqual(cm["collision_count"], 0)
            self.assertEqual(cm["allowed_touch_count"], 1)
            pair_ac = next(
                p for p in cm["pairs"]
                if {p["part_a"], p["part_b"]} == {"Housing_Block", "Board_Assembly"}
            )
            self.assertAlmostEqual(pair_ac["min_clearance_mm"], 5.0, delta=0.05)

            # Verify clear USB-C sweep
            self.assertEqual(len(report["usbc_sweeps"]), 1)
            self.assertTrue(report["usbc_sweeps"][0]["passed"])
            self.assertEqual(report["usbc_sweeps"][0]["obstructed_by"], [])

            # Verify watertight asymmetric block audit (20 x 25 x 15 = 7500 mm^3, min wall 15.0 mm)
            audit = report["mesh_audits"][0]
            self.assertTrue(audit["is_watertight"])
            self.assertEqual(audit["non_manifold_edges"], 0)
            self.assertEqual(audit["non_manifold_verts"], 0)
            self.assertEqual(audit["non_contiguous_edges"], 0)
            self.assertAlmostEqual(audit["signed_volume_mm3"], 7500.0, delta=1.0)
            self.assertAlmostEqual(audit["min_wall_thickness_mm"], 15.0, delta=0.05)
            self.assertTrue(audit["passes_fdm_wall_thickness"])
            self.assertTrue(audit["passes_cnc_wall_thickness"])
            self.assertAlmostEqual(audit["overhang_area_mm2"], 0.0, delta=0.05)

            # Verify Cycles Metal + OIDN PNG render
            render_info = report["renders"][0]
            self.assertTrue(render_png.is_file())
            png_bytes = render_png.read_bytes()
            self.assertTrue(png_bytes.startswith(b"\x89PNG\r\n\x1a\n"))
            self.assertEqual(render_info["engine_used"], "CYCLES")
            self.assertEqual(render_info["denoiser_used"], "OPENIMAGEDENOISE")
            self.assertIn(render_info["compute_device_used"], ("GPU", "CPU"))

            # Verify OwO Studio GLB + manifest
            self.assertTrue(glb_out.is_file())
            self.assertTrue(glb_out.read_bytes().startswith(b"glTF"))
            manifest = json.loads(manifest_out.read_text(encoding="utf-8"))
            self.assertEqual(manifest["component_count"], 3)

            # Verify exact mm-scaled STL bbox (1000.0x export -> exact asymmetric min/max per axis)
            self.assertTrue(stl_out.is_file())
            bpy.ops.wm.read_factory_settings(use_empty=True)
            res = bpy.ops.wm.stl_import(filepath=str(stl_out), global_scale=1.0)
            self.assertEqual(res, {"FINISHED"})
            stl_objs = [o for o in bpy.context.scene.objects if o.type == "MESH"]
            self.assertEqual(len(stl_objs), 1)
            corners = [stl_objs[0].matrix_world @ Vector(c) for c in stl_objs[0].bound_box]
            self.assertAlmostEqual(min(v.x for v in corners), -10.0, delta=0.05)
            self.assertAlmostEqual(max(v.x for v in corners), 10.0, delta=0.05)
            self.assertAlmostEqual(min(v.y for v in corners), 0.0, delta=0.05)
            self.assertAlmostEqual(max(v.y for v in corners), 25.0, delta=0.05)
            self.assertAlmostEqual(min(v.z for v in corners), 0.0, delta=0.05)
            self.assertAlmostEqual(max(v.z for v in corners), 15.0, delta=0.05)

    def test_negative_overlapping_bvh_and_obstructed_usbc_sweep(self):
        tmp_root = resolve_temp_dir("test_headless_runner")
        with tempfile.TemporaryDirectory(dir=str(tmp_root), prefix="neg_bvh_") as tmp_dir:
            tmp = Path(tmp_dir)
            box_a = _write_box_obj_mm(tmp / "Box_A.obj", (0.0, 0.0, 0.0), (10.0, 10.0, 10.0))
            # Overlaps Box_A by 2.0 mm in X
            box_b = _write_box_obj_mm(tmp / "Box_B.obj", (8.0, 0.0, 0.0), (18.0, 10.0, 10.0))
            # Blocker directly in front of USB-C plug sweep along +Y
            blocker = _write_box_obj_mm(tmp / "Port_Blocker.obj", (-5.0, 25.0, 5.0), (5.0, 28.0, 15.0))

            report_path = tmp / "report.json"
            job_path = tmp / "job.json"
            job_path.write_text(
                json.dumps(
                    {
                        "schema_version": SCHEMA_VERSION,
                        "report_path": str(report_path),
                        "inputs": [
                            {"name": "Box_A", "path": str(box_a)},
                            {"name": "Box_B", "path": str(box_b)},
                            {"name": "Port_Blocker", "path": str(blocker)},
                        ],
                        "collision_matrix": {"enabled": True},
                        "usbc_port_sweeps": [
                            {
                                "name": "Obstructed_Port",
                                "origin_mm": [0.0, 20.0, 10.0],
                                "axis": [0.0, 1.0, 0.0],
                                "width_mm": 12.5,
                                "height_mm": 7.0,
                                "length_mm": 18.0,
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )

            report = run_job_from_file(job_path)
            self.assertFalse(report["passed"])
            self.assertFalse(report["collision_matrix"]["passed"])
            self.assertEqual(report["collision_matrix"]["collision_count"], 1)
            pair_ab = next(
                p for p in report["collision_matrix"]["pairs"]
                if {p["part_a"], p["part_b"]} == {"Box_A", "Box_B"}
            )
            self.assertTrue(pair_ab["colliding"])
            self.assertGreater(pair_ab["overlap_triangle_pairs"], 0)

            sweep = report["usbc_sweeps"][0]
            self.assertFalse(sweep["passed"])
            self.assertIn("Port_Blocker", sweep["obstructed_by"])

    def test_negative_non_manifold_thin_walls_and_overhang(self):
        tmp_root = resolve_temp_dir("test_headless_runner")
        with tempfile.TemporaryDirectory(dir=str(tmp_root), prefix="neg_mesh_") as tmp_dir:
            tmp = Path(tmp_dir)
            open_mesh = _write_box_obj_mm(tmp / "Open_Box.obj", (0.0, 0.0, 0.0), (10.0, 10.0, 10.0), open_top=True)
            thin_050 = _write_box_obj_mm(tmp / "Wall_050.obj", (20.0, 0.0, 0.0), (40.0, 20.0, 0.50))
            thin_100 = _write_box_obj_mm(tmp / "Wall_100.obj", (50.0, 0.0, 0.0), (70.0, 20.0, 1.00))
            overhang_l = _write_l_bracket_overhang_obj_mm(tmp / "Overhang_Bracket.obj")

            report_path = tmp / "report.json"
            job_path = tmp / "job.json"
            job_path.write_text(
                json.dumps(
                    {
                        "schema_version": SCHEMA_VERSION,
                        "report_path": str(report_path),
                        "inputs": [
                            {"name": "Open_Box", "path": str(open_mesh)},
                            {"name": "Wall_050", "path": str(thin_050)},
                            {"name": "Wall_100", "path": str(thin_100)},
                            {"name": "Overhang_Bracket", "path": str(overhang_l)},
                        ],
                        "mesh_audits": {
                            "enabled": True,
                            "fdm_min_wall_mm": 0.80,
                            "cnc_min_wall_mm": 1.35,
                            "overhang_angle_deg": 45.0,
                        },
                    }
                ),
                encoding="utf-8",
            )

            report = run_job_from_file(job_path)
            self.assertFalse(report["passed"])
            audits = {entry["name"]: entry for entry in report["mesh_audits"]}

            # Open mesh fails watertight / manifold check
            self.assertFalse(audits["Open_Box"]["is_watertight"])
            self.assertGreater(audits["Open_Box"]["non_manifold_edges"], 0)
            self.assertGreater(audits["Open_Box"]["boundary_edges"], 0)

            # 0.50 mm wall fails BOTH FDM (>= 0.80) and CNC (>= 1.35)
            self.assertAlmostEqual(audits["Wall_050"]["min_wall_thickness_mm"], 0.50, delta=0.02)
            self.assertFalse(audits["Wall_050"]["passes_fdm_wall_thickness"])
            self.assertFalse(audits["Wall_050"]["passes_cnc_wall_thickness"])

            # 1.00 mm wall PASSES FDM (>= 0.80) and FAILS CNC (>= 1.35)
            self.assertAlmostEqual(audits["Wall_100"]["min_wall_thickness_mm"], 1.00, delta=0.02)
            self.assertTrue(audits["Wall_100"]["passes_fdm_wall_thickness"])
            self.assertFalse(audits["Wall_100"]["passes_cnc_wall_thickness"])

            # L-bracket overhang has ~100 mm^2 downward overhang area (> 45 deg)
            self.assertTrue(audits["Overhang_Bracket"]["is_watertight"])
            self.assertAlmostEqual(audits["Overhang_Bracket"]["overhang_area_mm2"], 100.0, delta=0.5)

    def test_schema_validation_rejects_unknown_keys_and_invalid_sections(self):
        with self.assertRaises(JobValidationError):
            validate_job_spec({"schema_version": "9.9.9", "report_path": "r.json", "inputs": []})
        with self.assertRaises(JobValidationError):
            validate_job_spec(
                {
                    "schema_version": SCHEMA_VERSION,
                    "report_path": "r.json",
                    "inputs": [],
                    "python_eval": "import os",
                }
            )
        with self.assertRaises(JobValidationError):
            validate_job_spec(
                {
                    "schema_version": SCHEMA_VERSION,
                    "report_path": "r.json",
                    "inputs": [{"name": "A", "path": "a.obj"}],
                    "collision_matrix": "yes",
                }
            )
        with self.assertRaises(JobValidationError):
            validate_job_spec(
                {
                    "schema_version": SCHEMA_VERSION,
                    "report_path": "r.json",
                    "inputs": [{"name": "A", "path": "a.obj"}],
                    "mesh_audits": {"enabled": True, "overhang_angle_deg": 95.0},
                }
            )
        with self.assertRaises(JobValidationError):
            validate_job_spec(
                {
                    "schema_version": SCHEMA_VERSION,
                    "report_path": "r.json",
                    "inputs": [{"name": "A", "path": "a.obj"}],
                    "usbc_port_sweeps": [
                        {
                            "name": "Zero_Up",
                            "origin_mm": [0.0, 0.0, 0.0],
                            "axis": [0.0, 1.0, 0.0],
                            "up_axis": [0.0, 0.0, 0.0],
                        }
                    ],
                }
            )

    def test_rotated_glb_contained_solid_collision_and_zero_orphan_datablocks(self):
        tmp_root = resolve_temp_dir("test_headless_runner")
        with tempfile.TemporaryDirectory(dir=str(tmp_root), prefix="rot_contain_") as tmp_dir:
            tmp = Path(tmp_dir)
            # Asymmetric 20 x 6 x 4 mm GLB bar rotated 90 deg around Z -> becomes 6 x 20 x 4 mm
            bar_glb = _export_textured_glb_fixture(tmp / "Bar.glb", (-10.0, -3.0, 0.0), (10.0, 3.0, 4.0), name="Bar")
            outer_obj = _write_box_obj_mm(tmp / "Outer_Shell.obj", (30.0, 0.0, 0.0), (60.0, 30.0, 30.0))
            # Inner cube strictly enclosed inside Outer_Shell (no surface triangle intersection!)
            inner_obj = _write_box_obj_mm(tmp / "Inner_Cube.obj", (40.0, 10.0, 10.0), (50.0, 20.0, 20.0))

            report_path = tmp / "report.json"
            job_path = tmp / "job.json"
            job_path.write_text(
                json.dumps(
                    {
                        "schema_version": SCHEMA_VERSION,
                        "report_path": str(report_path),
                        "inputs": [
                            {"name": "Rotated_Bar", "path": str(bar_glb), "rotation_deg": [0.0, 0.0, 90.0]},
                            {"name": "Outer_Shell", "path": str(outer_obj)},
                            {"name": "Inner_Cube", "path": str(inner_obj)},
                        ],
                        "collision_matrix": {"enabled": True},
                    }
                ),
                encoding="utf-8",
            )
            report = run_job_from_file(job_path)
            bar_meta = next(p for p in report["imported_parts"] if p["name"] == "Rotated_Bar")
            # Verifies rotation_deg applied on glTF (QUATERNION -> XYZ) and exact evaluated AABB
            self.assertAlmostEqual(bar_meta["bbox_mm"]["size_mm"][0], 6.0, delta=0.05)
            self.assertAlmostEqual(bar_meta["bbox_mm"]["size_mm"][1], 20.0, delta=0.05)

            # Verifies strictly contained solid is flagged as colliding
            self.assertFalse(report["collision_matrix"]["passed"])
            pair_oi = next(
                p for p in report["collision_matrix"]["pairs"]
                if {p["part_a"], p["part_b"]} == {"Outer_Shell", "Inner_Cube"}
            )
            self.assertTrue(pair_oi["colliding"])
            self.assertEqual(pair_oi["min_clearance_mm"], 0.0)

            # Verifies zero orphaned meshes/lights/cameras remain after imports
            orphan_meshes = [m.name for m in bpy.data.meshes if m.users == 0]
            orphan_lights = [l.name for l in bpy.data.lights if l.users == 0]
            orphan_cameras = [c.name for c in bpy.data.cameras if c.users == 0]
            self.assertEqual(orphan_meshes, [])
            self.assertEqual(orphan_lights, [])
            self.assertEqual(orphan_cameras, [])

    def test_eevee_preview_datum_drift_failure_and_alias_lookup(self):
        tmp_root = resolve_temp_dir("test_headless_runner")
        with tempfile.TemporaryDirectory(dir=str(tmp_root), prefix="eevee_alias_") as tmp_dir:
            tmp = Path(tmp_dir)
            alias_obj = _write_box_obj_mm(tmp / "TERM_Shell_6061.obj", (-5.0, 0.0, 0.0), (5.0, 10.0, 10.0))

            # Verify unified §3.1 alias lookup works in CadImportBridge too
            bridge = CadImportBridge(export_dir=tmp, require_export_dir=True)
            self.assertEqual(bridge.find_override_file("CNC_Aluminum_Top_Shell"), alias_obj)

            # Verify datum drift failure + optional BLENDER_EEVEE preview render
            report_path = tmp / "report.json"
            eevee_png = tmp / "eevee_preview.png"
            job_path = tmp / "job.json"
            job_path.write_text(
                json.dumps(
                    {
                        "schema_version": SCHEMA_VERSION,
                        "report_path": str(report_path),
                        "inputs": [{"name": "Shell_Part", "path": str(alias_obj)}],
                        "datum_checks": [
                            {
                                "name": "Shell_Part",
                                "expected_size_mm": [78.0, 67.0, 50.0],
                                "tolerance_mm": 0.05,
                            }
                        ],
                        "renders": [
                            {
                                "name": "EEVEE_Preview",
                                "output_path": str(eevee_png),
                                "camera_location_mm": [-40.0, -40.0, 35.0],
                                "camera_target_mm": [0.0, 5.0, 5.0],
                                "width": 128,
                                "height": 96,
                                "samples": 4,
                                "engine": "BLENDER_EEVEE",
                                "use_denoising": False,
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            report = run_job_from_file(job_path)
            self.assertFalse(report["passed"])
            self.assertFalse(report["datum_checks"][0]["passed"])
            self.assertGreater(report["datum_checks"][0]["max_drift_mm"], 10.0)
            self.assertTrue(eevee_png.is_file())
            self.assertTrue(eevee_png.read_bytes().startswith(b"\x89PNG\r\n\x1a\n"))
            self.assertEqual(report["renders"][0]["engine_used"], "BLENDER_EEVEE")


def run_suite():
    """Execute the headless runner test suite and exit with non-zero status on failure."""
    loader = unittest.TestLoader()
    suite = loader.loadTestsFromTestCase(UnifiedCadBridgeAndRunnerTests)
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    sys.exit(0 if result.wasSuccessful() else 1)


if __name__ == "__main__":
    run_suite()

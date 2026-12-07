"""Unified offline CAD-to-Blender import and per-component mesh override bridge.

Reconciles the legacy terminal-v3 and owo-pad CAD bridges into one canonical
ADR-0014 / ADR-0015 offline implementation:
  - Native Blender 5.2 LTS importers for .glb/.gltf, .usd/.usdz, .obj, and .stl
  - Canonical build123d / KiCad 10 world frame (forward_axis="Y", up_axis="Z",
    explicit mm->m unit scaling of 0.001 for unitless .obj/.stl files)
  - Unified component naming aliases (PAD_* / TERM_* from mfg-prep/08 §3.1)
  - Offline-only .step/.stp ingestion strictly via an injected `step_converter_cmd`
    (compatible with `mcad_bridge.py step-to-glb`), failing fast with `CadImportError`
    when no offline converter is provided (zero online PyPI downloads)
  - Deterministic child-parent transform preservation and deduplicated orphan datablock cleanup
"""

from __future__ import annotations

import math
import os
import subprocess
import tempfile
from pathlib import Path

import bpy
from mathutils import Matrix, Vector

MM = 0.001
"""Millimeters-to-meters scale factor converting CAD mm coordinates into Blender meters."""

CANONICAL_FORWARD_AXIS = "Y"
"""Canonical OBJ/STL forward axis preserving build123d/KiCad +Y rearward without Z-flip."""

CANONICAL_UP_AXIS = "Z"
"""Canonical OBJ/STL up axis matching the ADR-0011 Z-up desk coordinate frame."""

NATIVE_MESH_EXTENSIONS = (".glb", ".gltf", ".usdz", ".usd", ".obj", ".stl")
"""CAD mesh extensions natively supported by Blender 5.2 LTS without external conversion."""

STEP_EXTENSIONS = (".step", ".stp")
"""B-Rep STEP extensions requiring an injected offline converter command."""

SUPPORTED_EXTENSIONS = NATIVE_MESH_EXTENSIONS + STEP_EXTENSIONS
"""Priority-ordered CAD override file extensions probed per component."""

DEFAULT_CAD_EXPORT_SUBPATH = Path("hardware/mcad/exports/terminal-v3")
"""Default relative export subpath used by Terminal V3 scene builders."""

DEFAULT_EXPORTS_DIR = Path(__file__).resolve().parents[2] / "mcad" / "exports"
"""Default absolute export directory used by OwO Pad and Docked scene builders."""

STEP_CONVERSION_TIMEOUT_SECONDS = 120
"""Wall-clock timeout in seconds for an injected offline STEP-to-GLB converter."""

ORIGIN_XY_TOLERANCE_M = 0.001
"""1.0 mm XY threshold distinguishing local-origin part exports from world-placed assemblies."""

ORIGIN_Z_TOLERANCE_M = 0.005
"""5.0 mm Z threshold allowing bottom-anchored Z=0..h CAD parts to relocate to assembly datums."""

CAD_COMPONENT_ALIASES = {
    "OwO_Pad_Aluminum_Top_Shell": ("PAD_Shell_6061",),
    "OwO_Pad_Weighted_Base_Brass": ("PAD_BrassBase_C360",),
    "OwO_Pad_Diffuser_Rim_Polycarbonate": ("PAD_Diffuser_PC",),
    "OwO_Pad_Silicone_Desk_Foot": ("PAD_Foot_Silicone",),
    "OwO_Pad_Main_PCB_FR4_ENIG": ("PAD_PCB_Main",),
    "OwO_Pad_FR4_Switch_Plate": ("PAD_Plate_FR4",),
    "OwO_Pad_Poron_Plate_Foam": ("PAD_Foam_Poron",),
    "Mill_Max_399_Flat_Pogo_Target_Header": ("PAD_Target_399",),
    "OwO_Terminal_V3_Aluminum_Top_Shell": ("TERM_Shell_6061",),
    "OwO_Terminal_V3_Weighted_Base_Brass": ("TERM_BrassBase_C360",),
    "OwO_Terminal_V3_Diffuser_Rim_Polycarbonate": ("TERM_Diffuser_PC",),
    "OwO_Terminal_V3_Silicone_Desk_Foot": ("TERM_Foot_Silicone",),
    "OwO_Terminal_V3_Main_PCB_FR4_ENIG": ("TERM_PCB_Main",),
    "CNC_Aluminum_Top_Shell": ("TERM_Shell_6061",),
    "CNC_Brass_Weighted_Base": ("TERM_BrassBase_C360",),
    "Smoky_Polycarbonate_Diffuser_Rim": ("TERM_Diffuser_PC",),
    "Recessed_Silicone_Desk_Foot_Pad": ("TERM_Foot_Silicone",),
    "Terminal_Motherboard_Four_Layer_PCB": ("TERM_PCB_Main",),
}
"""Canonical lookup aliases mapping verbose Blender object names to mfg-prep/08 CAD filenames."""


class CadImportError(RuntimeError):
    """Raised when a CAD file cannot be converted or imported cleanly into Blender."""


def resolve_temp_dir(subdir=None):
    """Return a writable temporary directory honoring OWO_BLENDER_TMPDIR, OWO_TMP_DIR, TMPDIR, or system temp."""
    override = os.environ.get("OWO_BLENDER_TMPDIR", "").strip()
    if override:
        target = Path(override) / subdir if subdir else Path(override)
        target.mkdir(parents=True, exist_ok=True)
        return target
    base = (
        os.environ.get("OWO_TMP_DIR", "").strip()
        or os.environ.get("TMPDIR", "").strip()
        or tempfile.gettempdir()
    )
    leaf = subdir if subdir else "32-blender-terminal-v3"
    target = Path(base) / "owo-terminal" / leaf
    target.mkdir(parents=True, exist_ok=True)
    return target


def finalize_cad_shading(obj, split_angle_deg=26.0):
    """Apply smooth shading and a CAD Edge Split modifier compatible with Blender 5.2 LTS."""
    mesh = obj.data
    for poly in mesh.polygons:
        poly.use_smooth = True
    mesh.update()
    for mod in list(obj.modifiers):
        if mod.type == "EDGE_SPLIT":
            obj.modifiers.remove(mod)
    mod = obj.modifiers.new(name="CAD_EdgeSplit", type="EDGE_SPLIT")
    mod.use_edge_angle = True
    mod.split_angle = math.radians(split_angle_deg)
    mod.use_edge_sharp = True


def recenter_object_origin(obj):
    """Shift mesh vertices so obj.location aligns with its world bounding-box center."""
    mesh = obj.data
    if not mesh.vertices:
        return obj
    xs = [vert.co.x for vert in mesh.vertices]
    ys = [vert.co.y for vert in mesh.vertices]
    zs = [vert.co.z for vert in mesh.vertices]
    local_center = Vector(
        (0.5 * (min(xs) + max(xs)), 0.5 * (min(ys) + max(ys)), 0.5 * (min(zs) + max(zs)))
    )
    if local_center.length > 1e-9:
        for vert in mesh.vertices:
            vert.co -= local_center
        mesh.update()
        world_delta = obj.matrix_basis.to_3x3() @ local_center
        obj.location += world_delta
    return obj


def purge_orphan_datablock_by_name(obj_type, datablock_name):
    """Remove a zero-user Blender datablock looked up safely by name (avoids freed StructRNA access)."""
    collection_by_type = {
        "MESH": bpy.data.meshes,
        "LIGHT": bpy.data.lights,
        "CAMERA": bpy.data.cameras,
        "CURVE": bpy.data.curves,
    }
    collection = collection_by_type.get(obj_type)
    if collection is None:
        return
    datablock = collection.get(datablock_name)
    if datablock is not None and datablock.users == 0:
        collection.remove(datablock)


def _purge_new_orphan_materials(before_materials):
    """Remove any materials created since before_materials snapshot that now have zero users."""
    for mat_name in list(bpy.data.materials.keys()):
        if mat_name not in before_materials:
            mat = bpy.data.materials.get(mat_name)
            if mat is not None and mat.users == 0:
                bpy.data.materials.remove(mat)


def join_mesh_objects(primary_obj, secondary_objs):
    """Join secondary mesh objects into primary_obj and purge deduplicated orphan mesh datablocks."""
    if not secondary_objs:
        return primary_obj
    # Deduplicate by name so instanced glTF/USD meshes never trigger freed-StructRNA ReferenceError.
    orphan_mesh_names = {obj.data.name for obj in secondary_objs if obj.data is not None}
    bpy.ops.object.select_all(action="DESELECT")
    primary_obj.select_set(True)
    for obj in secondary_objs:
        obj.select_set(True)
    bpy.context.view_layer.objects.active = primary_obj
    result = bpy.ops.object.join()
    if result != {"FINISHED"}:
        raise CadImportError(f"bpy.ops.object.join() failed for {primary_obj.name}: {result}")
    for mesh_name in orphan_mesh_names:
        purge_orphan_datablock_by_name("MESH", mesh_name)
    return primary_obj


def _remove_non_mesh_objects(non_mesh_objects):
    """Unlink and delete imported non-mesh helper objects and their deduplicated zero-user datablocks."""
    orphan_keys = set()
    for obj in non_mesh_objects:
        if obj.name not in bpy.data.objects:
            continue
        if obj.data is not None:
            orphan_keys.add((obj.type, obj.data.name))
        bpy.data.objects.remove(obj, do_unlink=True)
    for obj_type, datablock_name in orphan_keys:
        purge_orphan_datablock_by_name(obj_type, datablock_name)


def convert_step_to_glb(step_path, step_converter_cmd, out_dir):
    """Convert a .step/.stp file to .glb via an injected offline converter command.

    Raises CadImportError immediately if step_converter_cmd is unset or fails, never
    invoking any online package runner.
    """
    step_file = Path(step_path)
    if not step_converter_cmd:
        raise CadImportError(
            f"Cannot import STEP override '{step_file.name}': no offline step_converter_cmd configured "
            "(inject an offline converter such as `uv run --directory hardware --offline ...` "
            "or export .glb/.gltf/.obj/.stl from build123d/KiCad)."
        )
    if not step_file.is_file():
        raise CadImportError(f"STEP file does not exist: {step_file}")

    target_dir = Path(out_dir)
    target_dir.mkdir(parents=True, exist_ok=True)
    out_glb = target_dir / f"{step_file.stem}.glb"
    cmd = [*[str(part) for part in step_converter_cmd], str(step_file), str(out_glb)]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            check=False,
            timeout=STEP_CONVERSION_TIMEOUT_SECONDS,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise CadImportError(f"Offline STEP conversion failed for {step_file}: {exc}") from exc

    if proc.returncode != 0 or not out_glb.is_file():
        stderr_msg = proc.stderr.strip() or proc.stdout.strip() or "converter produced no GLB output"
        raise CadImportError(
            f"Offline STEP conversion failed for {step_file} (exit {proc.returncode}): {stderr_msg}"
        )
    return out_glb


def _run_blender_importer(
    filepath,
    source_unit_scale=MM,
    forward_axis=CANONICAL_FORWARD_AXIS,
    up_axis=CANONICAL_UP_AXIS,
    step_converter_cmd=None,
    scratch_dir=None,
):
    """Invoke the native Blender 5.2 importer for filepath (or offline STEP converter + glTF)."""
    path = Path(filepath)
    if not path.is_file():
        raise CadImportError(f"CAD file does not exist: {path}")

    ext = path.suffix.lower()
    if ext in STEP_EXTENSIONS:
        tmp_root = Path(scratch_dir) if scratch_dir is not None else resolve_temp_dir("step_cache")
        with tempfile.TemporaryDirectory(prefix="step_import_", dir=str(tmp_root)) as tmp_dir:
            converted_glb = convert_step_to_glb(path, step_converter_cmd, tmp_dir)
            result = bpy.ops.import_scene.gltf(filepath=str(converted_glb))
            if result != {"FINISHED"}:
                raise CadImportError(f"Converted GLB import failed for {path}: {result}")
        return

    if ext in (".glb", ".gltf"):
        result = bpy.ops.import_scene.gltf(filepath=str(path))
        if result != {"FINISHED"}:
            raise CadImportError(f"glTF import failed for {path}: {result}")
    elif ext in (".usd", ".usdz"):
        result = bpy.ops.wm.usd_import(filepath=str(path))
        if result != {"FINISHED"}:
            raise CadImportError(f"USD import failed for {path}: {result}")
    elif ext == ".obj":
        result = bpy.ops.wm.obj_import(
            filepath=str(path),
            forward_axis=forward_axis,
            up_axis=up_axis,
            global_scale=source_unit_scale,
        )
        if result != {"FINISHED"}:
            raise CadImportError(f"OBJ import failed for {path}: {result}")
    elif ext == ".stl":
        result = bpy.ops.wm.stl_import(
            filepath=str(path),
            forward_axis=forward_axis,
            up_axis=up_axis,
            global_scale=source_unit_scale,
        )
        if result != {"FINISHED"}:
            raise CadImportError(f"STL import failed for {path}: {result}")
    else:
        raise CadImportError(f"Unsupported CAD import extension: {ext}")


def import_mesh_file(
    filepath,
    component_name=None,
    source_unit_scale=MM,
    forward_axis=CANONICAL_FORWARD_AXIS,
    up_axis=CANONICAL_UP_AXIS,
    step_converter_cmd=None,
    scratch_dir=None,
    target_collection=None,
):
    """Import a CAD mesh file into one named Blender MESH object and purge orphan datablocks.

    Preserves world transforms from glTF/USD parent empties before detaching and removing
    non-mesh helper objects. Returns None if the file contained zero mesh objects.
    """
    path = Path(filepath)
    resolved_name = component_name or path.stem
    before_names = set(bpy.data.objects.keys())
    before_materials = set(bpy.data.materials.keys())

    _run_blender_importer(
        path,
        source_unit_scale=source_unit_scale,
        forward_axis=forward_axis,
        up_axis=up_axis,
        step_converter_cmd=step_converter_cmd,
        scratch_dir=scratch_dir,
    )

    bpy.context.view_layer.update()
    new_objects = [
        bpy.data.objects[obj_name]
        for obj_name in bpy.data.objects.keys()
        if obj_name not in before_names
    ]
    mesh_objects = [obj for obj in new_objects if obj.type == "MESH"]
    non_mesh_objects = [obj for obj in new_objects if obj.type != "MESH"]

    if not mesh_objects:
        _remove_non_mesh_objects(non_mesh_objects)
        _purge_new_orphan_materials(before_materials)
        return None

    # Detach meshes from glTF/USD parent empties before deleting parents so world transforms survive.
    for obj in mesh_objects:
        world_matrix = obj.matrix_world.copy()
        obj.parent = None
        obj.matrix_world = world_matrix
    bpy.context.view_layer.update()

    primary = mesh_objects[0]
    if len(mesh_objects) > 1:
        join_mesh_objects(primary, mesh_objects[1:])

    _remove_non_mesh_objects(non_mesh_objects)
    primary.name = resolved_name
    primary.data.name = resolved_name

    if target_collection is not None:
        for existing_coll in list(primary.users_collection):
            existing_coll.objects.unlink(primary)
        target_collection.objects.link(primary)

    _purge_new_orphan_materials(before_materials)
    return primary


def find_override_file(component_name, exports_dir):
    """Locate the highest-priority CAD file matching component_name or its §3.1 alias."""
    if exports_dir is None:
        return None
    if (
        not isinstance(component_name, str)
        or not component_name
        or "\x00" in component_name
        or "/" in component_name
        or "\\" in component_name
        or component_name in (".", "..")
    ):
        raise CadImportError(f"Invalid CAD component name for override lookup: {component_name!r}")

    target_dir = Path(exports_dir)
    if not target_dir.is_dir():
        return None
    stems = (component_name,) + CAD_COMPONENT_ALIASES.get(component_name, ())
    for stem in stems:
        for ext in NATIVE_MESH_EXTENSIONS:
            candidate = target_dir / f"{stem}{ext}"
            if candidate.is_file():
                return candidate
    for stem in stems:
        for ext in STEP_EXTENSIONS:
            candidate = target_dir / f"{stem}{ext}"
            if candidate.is_file():
                return candidate
    return None


class CadImportBridge:
    """Resolves optional per-component build123d / KiCad CAD overrides before procedural fallback."""

    def __init__(
        self,
        export_dir=None,
        step_converter_cmd=None,
        assume_mm_for_obj_stl=True,
        require_export_dir=False,
        forward_axis=CANONICAL_FORWARD_AXIS,
        up_axis=CANONICAL_UP_AXIS,
    ):
        """Initialize the bridge with an optional override directory and offline STEP converter."""
        if export_dir is not None:
            resolved = Path(export_dir)
            if require_export_dir and not resolved.is_dir():
                raise FileNotFoundError(
                    f"Specified CAD export directory does not exist: {resolved}"
                )
            self.export_dir = resolved
        else:
            self.export_dir = None
        self.step_converter_cmd = step_converter_cmd
        self.assume_mm_for_obj_stl = assume_mm_for_obj_stl
        self.forward_axis = forward_axis
        self.up_axis = up_axis
        self.import_log = []

    def find_override_file(self, component_name):
        """Return matching override Path for component_name (or alias), or None if absent."""
        return find_override_file(component_name, self.export_dir)

    def register_component(
        self,
        name,
        collection,
        bom_mpn,
        category,
        fallback_material,
        builder_fn,
        registry,
        manifest_entries,
        expected_location_mm=None,
        designator="",
        verbose_name="",
        value_or_spec="",
        subsystem="",
    ):
        """Import a matching CAD override first; otherwise run builder_fn and record provenance."""
        imported_obj, import_meta = self.try_import_component(
            component_name=name,
            target_collection=collection,
            fallback_material=fallback_material,
            expected_location_mm=expected_location_mm,
        )
        if imported_obj is not None:
            obj = imported_obj
            source_meta = import_meta
        else:
            obj = builder_fn()
            source_meta = {
                "geometry_source": "procedural",
                "source_file": None,
                "polygon_count": len(obj.data.polygons),
            }

        registry[name] = obj
        manifest_entries.append(
            {
                "object_name": name,
                "name": name,
                "designator": designator,
                "verbose_name": verbose_name or name.replace("_", " "),
                "mpn": bom_mpn,
                "value_or_spec": value_or_spec,
                "subsystem": subsystem or collection.name.replace("_", " "),
                "collection": collection.name,
                "category": category,
                **source_meta,
            }
        )
        return obj

    def try_import_component(
        self,
        component_name,
        target_collection,
        fallback_material=None,
        expected_location_mm=None,
    ):
        """Import a CAD mesh override if present; return (obj, metadata) or (None, None)."""
        override_path = self.find_override_file(component_name)
        if override_path is None:
            return None, None

        imported_obj = import_mesh_file(
            override_path,
            component_name=component_name,
            source_unit_scale=MM if self.assume_mm_for_obj_stl else 1.0,
            forward_axis=self.forward_axis,
            up_axis=self.up_axis,
            step_converter_cmd=self.step_converter_cmd,
            target_collection=target_collection,
        )
        if imported_obj is None:
            raise CadImportError(f"No mesh object produced when importing {override_path}")

        if len(imported_obj.data.materials) == 0 and fallback_material is not None:
            imported_obj.data.materials.append(fallback_material)

        finalize_cad_shading(imported_obj, 28.0)
        recenter_object_origin(imported_obj)

        # Relocate local-origin CAD exports to expected assembly datums while keeping world exports fixed.
        if expected_location_mm is not None and (
            abs(imported_obj.location.x) < ORIGIN_XY_TOLERANCE_M
            and abs(imported_obj.location.y) < ORIGIN_XY_TOLERANCE_M
            and abs(imported_obj.location.z) < ORIGIN_Z_TOLERANCE_M
        ):
            imported_obj.location = (
                expected_location_mm[0] * MM,
                expected_location_mm[1] * MM,
                expected_location_mm[2] * MM,
            )

        meta = {
            "geometry_source": "cad_import",
            "source_file": str(override_path),
            "polygon_count": len(imported_obj.data.polygons),
        }
        self.import_log.append({"name": component_name, **meta})
        return imported_obj, meta


def replace_object_mesh_from_file(
    target_obj,
    filepath,
    source_unit_scale=MM,
    world_space_export=False,
    step_converter_cmd=None,
    scratch_dir=None,
    forward_axis=CANONICAL_FORWARD_AXIS,
    up_axis=CANONICAL_UP_AXIS,
):
    """Replace target_obj.data in-place with CAD geometry while preserving PBR materials and metadata."""
    existing_materials = list(target_obj.data.materials)
    before_materials = set(bpy.data.materials.keys())
    imported_obj = import_mesh_file(
        filepath,
        component_name=f"{target_obj.name}_CadImportTmp",
        source_unit_scale=source_unit_scale,
        forward_axis=forward_axis,
        up_axis=up_axis,
        step_converter_cmd=step_converter_cmd,
        scratch_dir=scratch_dir,
    )
    if imported_obj is None:
        _purge_new_orphan_materials(before_materials)
        raise CadImportError(f"CAD export {filepath} contained zero mesh bodies")

    tmp_mesh_name = imported_obj.data.name
    try:
        bpy.context.view_layer.update()
        new_mesh = imported_obj.data.copy()
        new_mesh.name = f"{target_obj.name}_CadMesh"

        bake_mat = imported_obj.matrix_world.copy()
        if bake_mat != Matrix.Identity(4):
            new_mesh.transform(bake_mat)

        new_mesh.materials.clear()
        for mat in existing_materials:
            new_mesh.materials.append(mat)
        max_slot = max(0, len(new_mesh.materials) - 1)
        for poly in new_mesh.polygons:
            if poly.material_index > max_slot:
                poly.material_index = 0

        old_mesh_name = target_obj.data.name if target_obj.data is not None else None
        target_obj.data = new_mesh
        if world_space_export:
            target_obj.location = (0.0, 0.0, 0.0)
            target_obj.rotation_mode = "XYZ"
            target_obj.rotation_euler = (0.0, 0.0, 0.0)
            target_obj.scale = (1.0, 1.0, 1.0)
            target_obj["nominal_location_mm"] = [0.0, 0.0, 0.0]

        finalize_cad_shading(target_obj, 26.0)
        target_obj["geometry_source"] = "cad_override"
        target_obj["cad_override_file"] = str(filepath)

        if old_mesh_name is not None:
            purge_orphan_datablock_by_name("MESH", old_mesh_name)
    finally:
        if imported_obj.name in bpy.data.objects:
            bpy.data.objects.remove(imported_obj, do_unlink=True)
        purge_orphan_datablock_by_name("MESH", tmp_mesh_name)
        _purge_new_orphan_materials(before_materials)


def apply_cad_overrides(
    component_registry,
    exports_dir=None,
    source_unit_scale=MM,
    scratch_dir=None,
    world_space_export=False,
    step_converter_cmd=None,
    forward_axis=CANONICAL_FORWARD_AXIS,
    up_axis=CANONICAL_UP_AXIS,
):
    """Scan exports_dir and apply matching CAD mesh overrides in-place across component_registry."""
    target_dir = Path(exports_dir) if exports_dir is not None else DEFAULT_EXPORTS_DIR
    if not target_dir.is_dir():
        return []

    cache_dir = Path(scratch_dir) if scratch_dir is not None else resolve_temp_dir("step_cache")
    replaced = []
    for comp_name, comp_obj in component_registry.items():
        if comp_obj.type != "MESH":
            continue
        override_path = find_override_file(comp_name, target_dir)
        if override_path is None:
            continue
        replace_object_mesh_from_file(
            comp_obj,
            override_path,
            source_unit_scale=source_unit_scale,
            world_space_export=world_space_export,
            step_converter_cmd=step_converter_cmd,
            scratch_dir=cache_dir,
            forward_axis=forward_axis,
            up_axis=up_axis,
        )
        replaced.append(comp_name)
    return replaced


__all__ = [
    "CAD_COMPONENT_ALIASES",
    "CANONICAL_FORWARD_AXIS",
    "CANONICAL_UP_AXIS",
    "CadImportBridge",
    "CadImportError",
    "DEFAULT_CAD_EXPORT_SUBPATH",
    "DEFAULT_EXPORTS_DIR",
    "MM",
    "NATIVE_MESH_EXTENSIONS",
    "ORIGIN_XY_TOLERANCE_M",
    "ORIGIN_Z_TOLERANCE_M",
    "STEP_CONVERSION_TIMEOUT_SECONDS",
    "STEP_EXTENSIONS",
    "SUPPORTED_EXTENSIONS",
    "apply_cad_overrides",
    "convert_step_to_glb",
    "finalize_cad_shading",
    "find_override_file",
    "import_mesh_file",
    "join_mesh_objects",
    "purge_orphan_datablock_by_name",
    "recenter_object_origin",
    "replace_object_mesh_from_file",
    "resolve_temp_dir",
]

//! Canonical `hardware/owo-board.toml` workspace manifest loader and target path resolver.

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::dispatch::ToolDomainError;

/// Canonical workspace-relative path to the OwO hardware family manifest.
pub const DEFAULT_BOARD_MANIFEST_RELPATH: &str = "hardware/owo-board.toml";

/// Supported schema version for `hardware/owo-board.toml`.
pub const BOARD_MANIFEST_SCHEMA_VERSION: u32 = 1;

/// Gate 1 manufacturing hold metadata surfaced from `hardware/owo-board.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Gate1HoldSpec {
    /// Whether the Gate 1 manufacturing hold is currently active.
    pub active: bool,
    /// Human-readable GitHub issue reference (e.g., `"#22"`).
    pub issue: String,
    /// Numeric GitHub issue identifier (e.g., `22`).
    pub issue_number: u32,
    /// Workspace-relative path to `hardware/release-gates.toml`.
    pub release_gates_path: String,
    /// Plain-English explanation of the hold condition.
    pub reason: String,
}

/// Gate 1 bench fit coupon paths (`OWO-V3-COUPON-001`, `OWO-PAD-COUPON-001`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CouponSpec {
    /// Canonical part number (e.g., `"OWO-V3-COUPON-001"`).
    pub part_number: String,
    /// Workspace-relative STEP model path.
    pub step: String,
    /// Workspace-relative STL mesh path.
    pub stl: String,
    /// Workspace-relative 2D CNC/print drawing PDF path.
    pub pdf: String,
}

/// Native KiCad 10 ECAD paths for a board target.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EcadTargetSpec {
    /// KiCad 10 `.kicad_pro` path.
    pub project: String,
    /// Root KiCad 10 `.kicad_sch` schematic path.
    pub root_sch: String,
    /// Ordered list of all hierarchical `.kicad_sch` files (root first).
    pub sch_paths: Vec<String>,
    /// KiCad 10 `.kicad_pcb` board path.
    pub pcb: String,
    /// KiCad 10 `.kicad_dru` custom DRC rules path.
    pub dru: String,
    /// KiCad 10 `.kicad_jobset` export pipeline path.
    pub jobset: String,
    /// Populated 3D PCB `.step` export path.
    pub pcb_step: String,
    /// Optional companion switch-plate `.kicad_pcb` path (OwO Pad).
    pub switch_plate_pcb: Option<String>,
    /// Optional companion switch-plate `.step` path (OwO Pad).
    pub switch_plate_step: Option<String>,
    /// Declarative `connectivity-tests.toml` path.
    pub connectivity_tests: String,
    /// Canonical PCBWay BOM CSV path.
    pub bom_csv: String,
    /// Machine-readable KiCad 10 sign-off digest JSON path.
    pub signoff_json: String,
    /// Firmware C pin-lock header path.
    pub firmware_pin_header: String,
    /// Optional QMK `keyboard.json` pin-lock path (OwO Pad).
    pub qmk_keyboard_json: Option<String>,
    /// Locked board dimensions `[width_mm, height_mm, thickness_mm]`.
    pub pcb_dimensions_mm: [f64; 3],
}

/// Parametric `build123d` MCAD paths for a board or assembly target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McadTargetSpec {
    /// Parametric `build123d` Python builder script path.
    pub builder: String,
    /// Assembled `.step` B-Rep model path.
    pub assembly_step: String,
    /// Optional real-CAD `.glb` Digital Twin path (docked assembly).
    pub assembly_glb: Option<String>,
    /// Optional PCBWay CNC output directory path.
    pub pcbway_dir: Option<String>,
    /// Optional CNC aluminum shell `.step` path.
    pub shell_step: Option<String>,
    /// Optional CNC weighted base `.step` path.
    pub base_step: Option<String>,
    /// Optional polycarbonate diffuser rim `.step` path.
    pub diffuser_step: Option<String>,
    /// Optional 1018 steel magnet keeper `.step` path.
    pub keeper_step: Option<String>,
    /// Optional MJF prototype `.stl` mesh path.
    pub mjf_stl: Option<String>,
    /// Optional Gate 1 dock test coupon `.step` path.
    pub coupon_step: Option<String>,
    /// Optional MCAD sign-off JSON path.
    pub signoff_json: Option<String>,
    /// Optional per-part OBJ exports directory (docked assembly).
    pub exports_dir: Option<String>,
}

/// Read-only headless Blender 5.2 LTS verification and render scene paths.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlenderTargetSpec {
    /// Scene builder script path.
    pub scene_script: String,
    /// Optional studio render script path.
    pub render_script: Option<String>,
    /// Unified headless Blender runner script path.
    pub headless_runner: String,
    /// Optional CAD import bridge script path.
    pub cad_import_bridge: Option<String>,
    /// Exported components `.glb` path.
    pub components_glb: String,
    /// Exported components manifest JSON path.
    pub components_manifest: String,
}

/// Target entry in `hardware/owo-board.toml` (`owo-terminal`, `owo-pad`, or `docked`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BoardTargetSpec {
    /// Plain-English hardware display name.
    pub display_name: String,
    /// Target kind (`"board"` or `"assembly"`).
    pub kind: String,
    /// Optional PCBWay fabrication notes preset (`"terminal_v3"` or `"pad_v1"`).
    pub board_preset: Option<String>,
    /// Hardware revision label.
    pub revision: String,
    /// Optional `owo-mcad-bridge` target name (`"terminal"` or `"pad"`).
    pub mcad_target: Option<String>,
    /// Locked exterior bounding envelope `[x_mm, y_mm, z_mm]`.
    pub envelope_mm: [f64; 3],
    /// Optional coplanar diffuser rim Z bounds `[z_min_mm, z_max_mm]` (docked assembly).
    pub coplanar_diffuser_z_mm: Option<[f64; 2]>,
    /// Optional maximum allowed coplanar diffuser step in millimeters.
    pub coplanar_diffuser_max_step_mm: Option<f64>,
    /// Optional native KiCad 10 ECAD configuration (present for board targets).
    pub ecad: Option<EcadTargetSpec>,
    /// Parametric `build123d` MCAD configuration.
    pub mcad: Option<McadTargetSpec>,
    /// Headless Blender 5.2 LTS scene configuration.
    pub blender: Option<BlenderTargetSpec>,
}

/// Root document parsed from `hardware/owo-board.toml`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BoardManifest {
    /// Manifest schema version (must equal `1`).
    pub schema_version: u32,
    /// Hardware family title.
    pub family: String,
    /// Maximum combined unique passive R/C/L BOM SKUs across the family (`23`).
    pub passive_bom_max_family_skus: usize,
    /// Required custom KiCad library nickname (`"OwO-Custom-Parts"`).
    pub custom_library_name: String,
    /// Workspace-relative custom symbol library path.
    pub custom_symbol_library: String,
    /// Workspace-relative custom footprint library directory.
    pub custom_footprint_library: String,
    /// Workspace-relative 3D STEP shapes directory.
    pub custom_3dshapes_dir: String,
    /// Workspace-relative declarative release gates path.
    pub release_gates_path: String,
    /// Workspace-relative PCBWay package validator script path.
    pub pcbway_validator: String,
    /// Declarative Gate 1 `#22` hold metadata.
    pub gate1_hold: Gate1HoldSpec,
    /// Gate 1 bench fit coupons keyed by identifier.
    pub coupons: BTreeMap<String, CouponSpec>,
    /// Named hardware targets (`owo-terminal`, `owo-pad`, `docked`).
    pub targets: BTreeMap<String, BoardTargetSpec>,
}

impl BoardManifest {
    /// Looks up a target by exact name (`"owo-terminal"`, `"owo-pad"`, `"docked"`).
    pub fn target(&self, name: &str) -> Result<&BoardTargetSpec, ToolDomainError> {
        self.targets.get(name).ok_or_else(|| {
            let known: Vec<&str> = self.targets.keys().map(String::as_str).collect();
            ToolDomainError::new(
                "UNKNOWN_TARGET",
                format!(
                    "target '{name}' not found in {DEFAULT_BOARD_MANIFEST_RELPATH} (known targets: {})",
                    known.join(", ")
                ),
            )
        })
    }

    /// Looks up an ECAD board target and returns its [`EcadTargetSpec`].
    pub fn ecad_target(&self, name: &str) -> Result<&EcadTargetSpec, ToolDomainError> {
        let target = self.target(name)?;
        target.ecad.as_ref().ok_or_else(|| {
            ToolDomainError::new(
                "INVALID_TARGET",
                format!(
                    "target '{name}' in {DEFAULT_BOARD_MANIFEST_RELPATH} has no [ecad] section"
                ),
            )
        })
    }

    /// Returns every workspace-relative path declared in this manifest as `(field_label, relpath)`.
    #[must_use]
    pub fn all_declared_paths(&self) -> Vec<(String, &str)> {
        let mut out = vec![
            (
                "custom_symbol_library".to_owned(),
                self.custom_symbol_library.as_str(),
            ),
            (
                "custom_footprint_library".to_owned(),
                self.custom_footprint_library.as_str(),
            ),
            (
                "custom_3dshapes_dir".to_owned(),
                self.custom_3dshapes_dir.as_str(),
            ),
            (
                "release_gates_path".to_owned(),
                self.release_gates_path.as_str(),
            ),
            (
                "pcbway_validator".to_owned(),
                self.pcbway_validator.as_str(),
            ),
            (
                "gate1_hold.release_gates_path".to_owned(),
                self.gate1_hold.release_gates_path.as_str(),
            ),
        ];

        for (coupon_id, coupon) in &self.coupons {
            out.push((format!("coupons.{coupon_id}.step"), coupon.step.as_str()));
            out.push((format!("coupons.{coupon_id}.stl"), coupon.stl.as_str()));
            out.push((format!("coupons.{coupon_id}.pdf"), coupon.pdf.as_str()));
        }

        for (name, target) in &self.targets {
            if let Some(ecad) = &target.ecad {
                out.push((
                    format!("targets.{name}.ecad.project"),
                    ecad.project.as_str(),
                ));
                out.push((
                    format!("targets.{name}.ecad.root_sch"),
                    ecad.root_sch.as_str(),
                ));
                for (idx, sch) in ecad.sch_paths.iter().enumerate() {
                    out.push((
                        format!("targets.{name}.ecad.sch_paths[{idx}]"),
                        sch.as_str(),
                    ));
                }
                out.push((format!("targets.{name}.ecad.pcb"), ecad.pcb.as_str()));
                out.push((format!("targets.{name}.ecad.dru"), ecad.dru.as_str()));
                out.push((format!("targets.{name}.ecad.jobset"), ecad.jobset.as_str()));
                out.push((
                    format!("targets.{name}.ecad.pcb_step"),
                    ecad.pcb_step.as_str(),
                ));
                if let Some(p) = ecad.switch_plate_pcb.as_deref() {
                    out.push((format!("targets.{name}.ecad.switch_plate_pcb"), p));
                }
                if let Some(p) = ecad.switch_plate_step.as_deref() {
                    out.push((format!("targets.{name}.ecad.switch_plate_step"), p));
                }
                out.push((
                    format!("targets.{name}.ecad.connectivity_tests"),
                    ecad.connectivity_tests.as_str(),
                ));
                out.push((
                    format!("targets.{name}.ecad.bom_csv"),
                    ecad.bom_csv.as_str(),
                ));
                out.push((
                    format!("targets.{name}.ecad.signoff_json"),
                    ecad.signoff_json.as_str(),
                ));
                out.push((
                    format!("targets.{name}.ecad.firmware_pin_header"),
                    ecad.firmware_pin_header.as_str(),
                ));
                if let Some(p) = ecad.qmk_keyboard_json.as_deref() {
                    out.push((format!("targets.{name}.ecad.qmk_keyboard_json"), p));
                }
            }

            if let Some(mcad) = &target.mcad {
                out.push((
                    format!("targets.{name}.mcad.builder"),
                    mcad.builder.as_str(),
                ));
                out.push((
                    format!("targets.{name}.mcad.assembly_step"),
                    mcad.assembly_step.as_str(),
                ));
                for (field, opt) in [
                    ("assembly_glb", mcad.assembly_glb.as_deref()),
                    ("pcbway_dir", mcad.pcbway_dir.as_deref()),
                    ("shell_step", mcad.shell_step.as_deref()),
                    ("base_step", mcad.base_step.as_deref()),
                    ("diffuser_step", mcad.diffuser_step.as_deref()),
                    ("keeper_step", mcad.keeper_step.as_deref()),
                    ("mjf_stl", mcad.mjf_stl.as_deref()),
                    ("coupon_step", mcad.coupon_step.as_deref()),
                    ("signoff_json", mcad.signoff_json.as_deref()),
                    ("exports_dir", mcad.exports_dir.as_deref()),
                ] {
                    if let Some(p) = opt {
                        out.push((format!("targets.{name}.mcad.{field}"), p));
                    }
                }
            }

            if let Some(blender) = &target.blender {
                out.push((
                    format!("targets.{name}.blender.scene_script"),
                    blender.scene_script.as_str(),
                ));
                if let Some(p) = blender.render_script.as_deref() {
                    out.push((format!("targets.{name}.blender.render_script"), p));
                }
                out.push((
                    format!("targets.{name}.blender.headless_runner"),
                    blender.headless_runner.as_str(),
                ));
                if let Some(p) = blender.cad_import_bridge.as_deref() {
                    out.push((format!("targets.{name}.blender.cad_import_bridge"), p));
                }
                out.push((
                    format!("targets.{name}.blender.components_glb"),
                    blender.components_glb.as_str(),
                ));
                out.push((
                    format!("targets.{name}.blender.components_manifest"),
                    blender.components_manifest.as_str(),
                ));
            }
        }

        out
    }
}

/// Validates that a manifest path string is strictly workspace-relative with normal components only.
pub(crate) fn validate_manifest_relpath(label: &str, raw: &str) -> Result<(), ToolDomainError> {
    if raw.is_empty()
        || raw.contains('\0')
        || raw.contains('\\')
        || raw.chars().any(char::is_control)
    {
        return Err(ToolDomainError::new(
            "MANIFEST_INVALID_PATH",
            format!("{DEFAULT_BOARD_MANIFEST_RELPATH} field '{label}' contains illegal characters"),
        ));
    }
    let path = Path::new(raw);
    if path.is_absolute() {
        return Err(ToolDomainError::new(
            "MANIFEST_INVALID_PATH",
            format!(
                "{DEFAULT_BOARD_MANIFEST_RELPATH} field '{label}' must be workspace-relative, got `{raw}`"
            ),
        ));
    }
    let mut saw_component = false;
    for comp in path.components() {
        if !matches!(comp, Component::Normal(_)) {
            return Err(ToolDomainError::new(
                "MANIFEST_INVALID_PATH",
                format!(
                    "{DEFAULT_BOARD_MANIFEST_RELPATH} field '{label}' must use normalized relative segments only, got `{raw}`"
                ),
            ));
        }
        saw_component = true;
    }
    if !saw_component {
        return Err(ToolDomainError::new(
            "MANIFEST_INVALID_PATH",
            format!("{DEFAULT_BOARD_MANIFEST_RELPATH} field '{label}' must not be empty"),
        ));
    }
    Ok(())
}

/// Resolves the board manifest path beneath `workspace_root`, preferring `<workspace_root>/owo-board.toml`
/// for generic user workspaces and falling back to `<workspace_root>/hardware/owo-board.toml`.
#[must_use]
pub fn default_board_manifest_path(workspace_root: &Path) -> PathBuf {
    let primary = workspace_root.join("owo-board.toml");
    if primary.is_file() {
        primary
    } else {
        workspace_root.join(DEFAULT_BOARD_MANIFEST_RELPATH)
    }
}

/// Parses and validates a `hardware/owo-board.toml` document from UTF-8 text.
pub fn parse_board_manifest_str(toml_text: &str) -> Result<BoardManifest, ToolDomainError> {
    let manifest: BoardManifest = toml::from_str(toml_text).map_err(|err| {
        ToolDomainError::new(
            "MANIFEST_PARSE_ERROR",
            format!("failed to parse {DEFAULT_BOARD_MANIFEST_RELPATH}: {err}"),
        )
    })?;
    if manifest.schema_version != BOARD_MANIFEST_SCHEMA_VERSION {
        return Err(ToolDomainError::new(
            "MANIFEST_SCHEMA_ERROR",
            format!(
                "unsupported {DEFAULT_BOARD_MANIFEST_RELPATH} schema_version {} (expected {BOARD_MANIFEST_SCHEMA_VERSION})",
                manifest.schema_version
            ),
        ));
    }
    for (label, rel) in manifest.all_declared_paths() {
        validate_manifest_relpath(&label, rel)?;
    }
    Ok(manifest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use owo_cad_fs::{StagedTempDir, atomic_write_private, resolve_staging_root};

    #[test]
    fn default_board_manifest_prefers_workspace_root_over_legacy_hardware_dir()
    -> Result<(), Box<dyn std::error::Error>> {
        let ws = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(2)
            .ok_or("missing workspace root")?
            .to_path_buf();
        let staging = resolve_staging_root(&ws)?;
        let staged = StagedTempDir::create(&staging, "manifest-path-")?;

        // Without root owo-board.toml, falls back to legacy hardware/owo-board.toml.
        assert_eq!(
            default_board_manifest_path(staged.path()),
            staged.path().join(DEFAULT_BOARD_MANIFEST_RELPATH)
        );

        // With root owo-board.toml, resolves generic workspace path first.
        atomic_write_private(staged.path(), "owo-board.toml", b"schema_version = 1\n")?;
        assert_eq!(
            default_board_manifest_path(staged.path()),
            staged.path().join("owo-board.toml")
        );
        Ok(())
    }
}

//! Fixture-based integration tests for offline DFM rule profiles (`pcbway`, `jlcpcb`, `oshpark`, `generic`)
//! enforcing `ADR-0014` (`local_only = true`, `dfm.allow_cloud_upload = false`) with zero cloud upload.

use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use owo_cad_fs::{StagedTempDir, resolve_staging_root};
use owo_fab_pack::{
    BambuPrintabilitySummary, DfmCheckRequest, DfmMetrics, DfmProfile, DfmRuleStatus, FabPackError,
    PartPrintabilityRecord, run_dfm_check,
};

fn new_staged_dir(prefix: &str) -> Result<StagedTempDir, String> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .ok_or("missing workspace root")?;
    let staging_root =
        resolve_staging_root(workspace_root).map_err(|e| format!("resolve_staging_root: {e}"))?;
    StagedTempDir::create(&staging_root, prefix).map_err(|e| format!("StagedTempDir: {e}"))
}

fn write_file(path: &Path, contents: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    }
    fs::write(path, contents).map_err(|e| format!("write {}: {e}", path.display()))
}

#[allow(clippy::too_many_arguments)]
fn write_complete_fixture(
    root: &Path,
    wall_mm: f64,
    trace_width_mm: f64,
    trace_space_mm: f64,
    drill_mm: f64,
    annular_ring_mm: f64,
    solder_mask_dam_mm: f64,
) -> Result<(), String> {
    let via_size_mm = drill_mm + 2.0 * annular_ring_mm;
    let gerber_dir = root.join("gerbers");
    write_file(
        &gerber_dir.join("board-F_Cu.gtl"),
        "G04 Top Copper*\n%FSLAX46Y46*%\nM02*\n",
    )?;
    write_file(
        &gerber_dir.join("board-B_Cu.gbl"),
        "G04 Bottom Copper*\n%FSLAX46Y46*%\nM02*\n",
    )?;
    write_file(
        &gerber_dir.join("board-F_Mask.gts"),
        "G04 Top Mask*\n%FSLAX46Y46*%\nM02*\n",
    )?;
    write_file(
        &gerber_dir.join("board-Edge_Cuts.gm1"),
        "G04 Board Outline*\n%FSLAX46Y46*%\nM02*\n",
    )?;
    write_file(
        &gerber_dir.join("board-PTH.drl"),
        &format!("M48\nMETRIC,TZ\nT1C{drill_mm:.4}\n%\nT1\nX10Y10\nM30\n"),
    )?;

    write_file(
        &root.join("mcad/enclosure.step"),
        "ISO-10303-21;\nHEADER;\nENDSEC;\nDATA;\n#10 = MANIFOLD_SOLID_BREP('shell',#11);\nENDSEC;\nEND-ISO-10303-21;\n",
    )?;

    let kicad_pcb = format!(
        "(kicad_pcb (version 20240108)\n\
           (setup (solder_mask_min_width {solder_mask_dam_mm:.4}))\n\
           (net_class \"Default\" \"\" (clearance {trace_space_mm:.4}) (trace_width {trace_width_mm:.4}))\n\
           (segment (start 0 0) (end 10 0) (width {trace_width_mm:.4}) (layer \"F.Cu\") (net 1))\n\
           (via (at 5 5) (size {via_size_mm:.4}) (drill {drill_mm:.4}) (layers \"F.Cu\" \"B.Cu\") (net 1))\n\
         )\n"
    );
    write_file(&root.join("ecad/board.kicad_pcb"), &kicad_pcb)?;

    let printability = BambuPrintabilitySummary {
        blender_version: "5.2.1 LTS".to_owned(),
        min_fdm_wall_mm: 0.80,
        audited_part_count: 1,
        bvh_collision_count: 0,
        bvh_pairs_checked: 0,
        worst_min_wall_thickness_mm: Some(wall_mm),
        total_overhang_area_mm2: 0.0,
        parts: vec![PartPrintabilityRecord {
            name: "enclosure_shell".to_owned(),
            is_watertight: true,
            min_wall_thickness_mm: Some(wall_mm),
            passes_fdm_wall_thickness: wall_mm >= 0.80,
            overhang_angle_deg: 45.0,
            overhang_area_mm2: 0.0,
            needs_supports: false,
        }],
    };
    let printability_json =
        serde_json::to_string_pretty(&printability).map_err(|e| e.to_string())?;
    write_file(&root.join("printability-report.json"), &printability_json)?;

    Ok(())
}

#[test]
fn passing_board_and_enclosure_fixture_passes_all_four_profiles_offline() -> Result<(), String> {
    let temp = new_staged_dir("dfm-pass")?;
    write_complete_fixture(temp.path(), 1.20, 0.20, 0.20, 0.35, 0.20, 0.15)?;

    for profile in DfmProfile::all() {
        let req = DfmCheckRequest::new(profile, temp.path().to_path_buf());
        let report = run_dfm_check(&req).map_err(|e| format!("profile {profile}: {e}"))?;
        assert!(report.local_only);
        assert!(!report.allow_cloud_upload);
        assert_eq!(report.profile, profile);
        assert!(
            report.passed,
            "expected {profile} to pass: {:?}",
            report.rules
        );
        assert_eq!(report.passed_rules, 9);
        assert_eq!(report.failed_rules, 0);
        assert!(report.artifacts.gerber_complete);
        assert!(report.artifacts.excellon_complete);
        assert!(report.artifacts.step_complete);
    }

    Ok(())
}

#[test]
fn profile_thresholds_differentiate_pcbway_jlcpcb_oshpark_and_generic() -> Result<(), String> {
    // 1. 0.13 mm trace/space + 0.135 mm annular ring: passes JLCPCB (5 mil / 0.13 mm), fails PCBWay/OSH Park/Generic.
    let jlc_temp = new_staged_dir("dfm-jlc")?;
    write_complete_fixture(jlc_temp.path(), 1.20, 0.13, 0.13, 0.30, 0.135, 0.11)?;

    let jlc_report = run_dfm_check(&DfmCheckRequest::new(
        DfmProfile::Jlcpcb,
        jlc_temp.path().to_path_buf(),
    ))
    .map_err(|e| e.to_string())?;
    assert!(jlc_report.passed, "expected JLCPCB to pass");

    for stricter in [DfmProfile::PcbWay, DfmProfile::OshPark, DfmProfile::Generic] {
        let rep = run_dfm_check(&DfmCheckRequest::new(
            stricter,
            jlc_temp.path().to_path_buf(),
        ))
        .map_err(|e| e.to_string())?;
        assert!(
            !rep.passed,
            "expected {stricter} to fail 0.13 mm trace/space"
        );
        assert!(
            rep.rules
                .iter()
                .any(|r| r.id == "pcb_trace_width" && r.status == DfmRuleStatus::Fail)
        );
    }

    // 2. 0.26 mm drill + 0.13 mm annular ring: passes OSH Park (10 mil = 0.254 mm), fails PCBWay/JLCPCB/Generic (0.30 mm).
    let osh_temp = new_staged_dir("dfm-osh")?;
    write_complete_fixture(osh_temp.path(), 1.20, 0.16, 0.16, 0.26, 0.13, 0.11)?;

    let osh_report = run_dfm_check(&DfmCheckRequest::new(
        DfmProfile::OshPark,
        osh_temp.path().to_path_buf(),
    ))
    .map_err(|e| e.to_string())?;
    assert!(osh_report.passed, "expected OSH Park to pass 0.26 mm drill");

    for stricter in [DfmProfile::PcbWay, DfmProfile::Jlcpcb, DfmProfile::Generic] {
        let rep = run_dfm_check(&DfmCheckRequest::new(
            stricter,
            osh_temp.path().to_path_buf(),
        ))
        .map_err(|e| e.to_string())?;
        assert!(!rep.passed, "expected {stricter} to fail 0.26 mm drill");
        assert!(
            rep.rules
                .iter()
                .any(|r| r.id == "min_drill_diameter" && r.status == DfmRuleStatus::Fail)
        );
    }

    // 3. 0.85 mm enclosure wall: passes PCBWay/JLCPCB/OSH Park (0.80 mm), fails Generic (1.00 mm).
    let wall_temp = new_staged_dir("dfm-wall")?;
    write_complete_fixture(wall_temp.path(), 0.85, 0.20, 0.20, 0.35, 0.20, 0.15)?;

    for fab in [DfmProfile::PcbWay, DfmProfile::Jlcpcb, DfmProfile::OshPark] {
        let rep = run_dfm_check(&DfmCheckRequest::new(fab, wall_temp.path().to_path_buf()))
            .map_err(|e| e.to_string())?;
        assert!(rep.passed, "expected {fab} to pass 0.85 mm wall");
    }
    let generic_rep = run_dfm_check(&DfmCheckRequest::new(
        DfmProfile::Generic,
        wall_temp.path().to_path_buf(),
    ))
    .map_err(|e| e.to_string())?;
    assert!(!generic_rep.passed);
    assert!(
        generic_rep
            .rules
            .iter()
            .any(|r| r.id == "min_wall_thickness" && r.status == DfmRuleStatus::Fail)
    );

    Ok(())
}

#[test]
fn intentionally_failing_board_and_enclosure_reports_every_violation() -> Result<(), String> {
    let temp = new_staged_dir("dfm-fail")?;
    // Every single dimensional rule below threshold + Excellon in INCH mode (0.006 in = 0.1524 mm).
    write_file(
        &temp.path().join("gerbers/board-F_Cu.gtl"),
        "G04 Top Copper*\nM02*\n",
    )?;
    // Missing solder mask and outline -> gerber_completeness fails.
    // Inch Excellon drill with 0.006 in = 0.1524 mm drill -> min_drill_diameter fails.
    write_file(
        &temp.path().join("gerbers/board.drl"),
        "M48\nINCH,TZ\nT01C0.0060\n%\nT01\nX0100Y0100\nM30\n",
    )?;
    // Corrupt STEP file without ISO-10303-21 header -> step_completeness fails.
    write_file(&temp.path().join("enclosure.step"), "NOT A STEP FILE\n")?;

    let mut req = DfmCheckRequest::new(DfmProfile::PcbWay, temp.path().to_path_buf());
    req.metrics = Some(DfmMetrics {
        min_wall_thickness_mm: Some(0.55),
        min_trace_width_mm: Some(0.08),
        min_trace_space_mm: Some(0.08),
        min_drill_diameter_mm: None, // comes from INCH Excellon file (0.1524 mm)
        min_annular_ring_mm: Some(0.05),
        min_solder_mask_dam_mm: Some(0.04),
    });

    let report = run_dfm_check(&req).map_err(|e| e.to_string())?;
    assert!(!report.passed);
    assert_eq!(report.passed_rules, 1); // excellon_completeness passed
    assert_eq!(report.failed_rules, 8);
    assert!(!report.artifacts.gerber_complete);
    assert!(report.artifacts.excellon_complete);
    assert!(!report.artifacts.step_complete);

    let failed_ids: Vec<&str> = report
        .rules
        .iter()
        .filter(|r| r.status == DfmRuleStatus::Fail)
        .map(|r| r.id.as_str())
        .collect();
    for expected in [
        "min_wall_thickness",
        "pcb_trace_width",
        "pcb_trace_space",
        "min_drill_diameter",
        "min_annular_ring",
        "min_solder_mask_dam",
        "gerber_completeness",
        "step_completeness",
    ] {
        assert!(
            failed_ids.contains(&expected),
            "expected rule '{expected}' in failed_ids: {failed_ids:?}"
        );
    }

    Ok(())
}

#[test]
fn empty_directory_fails_closed_across_all_rules() -> Result<(), String> {
    let temp = new_staged_dir("dfm-empty")?;
    let report = run_dfm_check(&DfmCheckRequest::new(
        DfmProfile::Generic,
        temp.path().to_path_buf(),
    ))
    .map_err(|e| e.to_string())?;
    assert!(!report.passed);
    assert_eq!(report.passed_rules, 0);
    assert_eq!(report.failed_rules, 9);
    Ok(())
}

#[test]
fn enforces_allow_cloud_upload_false_symlink_rejection_and_path_hygiene() -> Result<(), String> {
    let temp = new_staged_dir("dfm-sec")?;

    // 1. allow_cloud_upload = true MUST fail closed.
    let mut cloud_req = DfmCheckRequest::new(DfmProfile::PcbWay, temp.path().to_path_buf());
    cloud_req.allow_cloud_upload = true;
    assert!(matches!(
        run_dfm_check(&cloud_req),
        Err(FabPackError::InvalidRequest { .. })
    ));

    // 2. Forbidden /tmp root MUST fail closed.
    let tmp_req = DfmCheckRequest::new(DfmProfile::PcbWay, PathBuf::from("/tmp"));
    assert!(matches!(
        run_dfm_check(&tmp_req),
        Err(FabPackError::InvalidRequest { .. })
    ));

    // 3. Negative or NaN inline metrics MUST fail closed.
    let mut nan_req = DfmCheckRequest::new(DfmProfile::PcbWay, temp.path().to_path_buf());
    nan_req.metrics = Some(DfmMetrics {
        min_wall_thickness_mm: Some(f64::NAN),
        ..DfmMetrics::default()
    });
    assert!(matches!(
        run_dfm_check(&nan_req),
        Err(FabPackError::InvalidRequest { .. })
    ));

    // 4. Symlink inside scanned target_dir MUST fail closed.
    let target_file = temp.path().join("real.txt");
    write_file(&target_file, "ok")?;
    symlink(&target_file, temp.path().join("escape.gtl"))
        .map_err(|e| format!("create symlink: {e}"))?;
    assert!(matches!(
        run_dfm_check(&DfmCheckRequest::new(
            DfmProfile::PcbWay,
            temp.path().to_path_buf()
        )),
        Err(FabPackError::PackageLayoutViolation { .. })
    ));

    Ok(())
}

#[test]
fn kicad_npth_zero_mask_default_excellon_m72_and_large_step_pass() -> Result<(), String> {
    let temp = new_staged_dir("dfm-edge")?;
    let gerbers = temp.path().join("gerbers");
    // Dot-separated KiCad Gerber naming (.gbr)
    write_file(&gerbers.join("board-F.Cu.gbr"), "G04 Top Copper*\nM02*\n")?;
    write_file(&gerbers.join("board-F.Mask.gbr"), "G04 Top Mask*\nM02*\n")?;
    write_file(&gerbers.join("board-Edge.Cuts.gbr"), "G04 Outline*\nM02*\n")?;
    // Excellon M72 (inch) with feed/speed before C0.015 (= 0.381 mm >= 0.30 mm)
    write_file(
        &gerbers.join("board.drl"),
        "M48\nM72\nT01F200S100C0.0150\n%\nT01\nX0100Y0100\nM30\n",
    )?;

    // Multi-hundred-KiB STEP file (> 300 KiB) where MANIFOLD_SOLID_BREP appears at the end.
    let mut big_step = String::from("ISO-10303-21;\nHEADER;\nENDSEC;\nDATA;\n");
    for i in 1..=6000 {
        big_step.push_str(&format!("#{i} = CARTESIAN_POINT('',({i}.0,0.0,0.0));\n"));
    }
    big_step.push_str(
        "#99999 = MANIFOLD_SOLID_BREP('enclosure',#99998);\nENDSEC;\nEND-ISO-10303-21;\n",
    );
    assert!(big_step.len() > 262_144);
    write_file(&temp.path().join("enclosure.step"), &big_step)?;

    // KiCad PCB with np_thru_hole mounting hole (size == drill) and default solder_mask_min_width 0.
    let kicad_pcb = "\
(kicad_pcb (version 20240108)
  (setup (solder_mask_min_width 0))
  (net_class \"Default\" \"\" (clearance 0.20) (trace_width 0.20))
  (segment (start 0 0) (end 10 0) (width 0.20) (layer \"F.Cu\") (net 1))
  (via (at 5 5) (size 0.70) (drill 0.35) (layers \"F.Cu\" \"B.Cu\") (net 1))
  (footprint \"MountingHole\"
    (pad \"\" np_thru_hole circle (at 0 0) (size 3.2 3.2) (drill 3.2) (layers \"*.Cu\" \"*.Mask\"))
  )
)
";
    write_file(&temp.path().join("board.kicad_pcb"), kicad_pcb)?;
    write_file(
        &temp.path().join("dfm-metrics.json"),
        r#"{ "min_wall_thickness_mm": 1.2, "min_solder_mask_dam_mm": 0.15 }"#,
    )?;

    let report = run_dfm_check(&DfmCheckRequest::new(
        DfmProfile::PcbWay,
        temp.path().to_path_buf(),
    ))
    .map_err(|e| e.to_string())?;
    assert!(
        report.passed,
        "expected edge fixture to pass: {:?}",
        report.rules
    );
    assert!(report.artifacts.gerber_complete);
    assert!(report.artifacts.excellon_complete);
    assert!(report.artifacts.step_complete);
    Ok(())
}

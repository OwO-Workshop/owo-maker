//! Comprehensive unit and integration tests for `owo-fab-pack` (`#85`).

use std::ffi::OsStr;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use owo_blender_bridge::{
    BlenderJobReport, CollisionMatrixReport, CollisionPairReport, MeshAuditReport,
};
use owo_cad_core::connectivity::ConnectivityReport;
use owo_cad_core::linter::{LintMetrics, LintReport};
use owo_cad_fs::{StagedTempDir, atomic_write_private, ensure_private_dir, resolve_staging_root};
use owo_fab_pack::{
    BambuBlenderGateSource, BambuBundleRequest, BambuPlateSource, BambuPrintGateThresholds,
    BambuSlicerDiscovery, BundleKind, DEFAULT_PCBWAY_VALIDATOR_RELPATH, DEFAULT_SLICER_TIMEOUT,
    DEFAULT_VALIDATOR_TIMEOUT, DIR_CNC_BASE, DIR_CNC_SHELL, DIR_DIFFUSER_RIM, DIR_MJF_PROTOTYPE,
    DIR_PCB_PCBA, EcadPreflightReports, FabPackError, GateStatus, McadPackSource, PcbCamSource,
    PcbPackInput, PcbWayPackRequest, PcbWayScope, PrintabilityReport, ReleaseManifest, ReleaseMode,
    build_bambu_studio_slice_args, check_banned_mpn_str, check_banned_mpns, default_gates_path,
    detect_bambu_studio_cli_with_seams, evaluate_release_gates, load_release_gates,
    package_bambu_bundle, package_pcbway_release, parse_release_gates_str, sha256_hex_bytes,
    sha256_hex_file, stamp_hold_banner, validate_black_and_gold_finish,
    verify_bambu_blender_preflight, verify_ecad_preflight, verify_strict_cpl_parity,
};
use owo_kicad_compiler::{
    BomMountType, BomRow, CplRow, DrcReport, DrcViolation, ErcReport, ErcSheetReport, ErcViolation,
    FabNotesSpec, PcbWayCamOutput, ZipEntry, build_deterministic_flat_zip, format_pcbway_bom_csv,
    format_pcbway_cpl_csv, render_fab_notes,
};
use owo_mcad_bridge::{BambuPlateReport, PlacedBoundingBoxMm, PlacedPlatePart};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn find_repo_root() -> Result<PathBuf, Box<dyn std::error::Error>> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let root = manifest_dir
        .ancestors()
        .nth(2)
        .ok_or("failed to resolve workspace root from CARGO_MANIFEST_DIR")?;
    Ok(root.to_path_buf())
}

/// Seeds a self-contained user workspace with a root `release-gates.toml` and a PCBWay
/// layout validator stub so tests verify generic workspace operation without `owo-hardware`.
fn seed_test_workspace(ws: &Path) -> TestResult {
    let gates_toml = r#"schema_version = 1

[[gates]]
id = "gate-1-caliper-freeze"
issue = 22
title = "Gate 1 mechanical & display caliper freeze"
status = "open"
blocks_production_release = true
hold_banner = "GATE 1 (#22) HOLD — PROTOTYPE ONLY: verify AMOLED COF, CES-693118, FH35C-45S-0.3SHW(50) Pin-1, and N52 magnet pockets."
"#;
    atomic_write_private(ws, "release-gates.toml", gates_toml.as_bytes())?;

    let validator_dir = ensure_private_dir(&ws.join(".claude/skills/pcbway-package/scripts"))?;
    let validator_py = r#"import os, sys
args = [a for a in sys.argv[1:] if not a.startswith("--")]
target = args[0] if args else "."
if not os.path.isdir(target):
    print(f"RED: missing directory {target}", file=sys.stderr)
    sys.exit(1)
print(f"GREEN: validated {target}")
"#;
    atomic_write_private(
        &validator_dir,
        "validate_pcbway_package.py",
        validator_py.as_bytes(),
    )?;
    Ok(())
}

fn create_test_staged_dir(prefix: &str) -> Result<StagedTempDir, Box<dyn std::error::Error>> {
    let root = find_repo_root()?;
    let staging_root = resolve_staging_root(&root)?;
    Ok(StagedTempDir::create(&staging_root, prefix)?)
}

fn clean_ecad_preflight() -> EcadPreflightReports {
    EcadPreflightReports {
        connectivity: ConnectivityReport {
            board: "OwO-Terminal-S1-Audio-V3".to_owned(),
            passed: true,
            total_rules: 11,
            passed_rules: 11,
            failed_rules: 0,
            results: Vec::new(),
        },
        erc: ErcReport {
            source: "OwO-Terminal-S1-Audio-V3.kicad_sch".to_owned(),
            kicad_version: "10.0.8".to_owned(),
            coordinate_units: "mm".to_owned(),
            sheets: Vec::new(),
        },
        drc: DrcReport {
            source: "OwO-Terminal-S1-Audio-V3.kicad_pcb".to_owned(),
            kicad_version: "10.0.8".to_owned(),
            coordinate_units: "mm".to_owned(),
            violations: Vec::new(),
            unconnected_items: Vec::new(),
            schematic_parity: Vec::new(),
        },
        lint: LintReport {
            project_name: "OwO-Terminal-S1-Audio-V3".to_owned(),
            passed: true,
            error_count: 0,
            warning_count: 0,
            findings: Vec::new(),
            metrics: LintMetrics::default(),
        },
    }
}

fn valid_bom_rows() -> Vec<BomRow> {
    vec![
        BomRow {
            line_number: 1,
            designators: vec!["U1".to_owned()],
            manufacturer: "Espressif".to_owned(),
            mpn: "ESP32-S3-WROOM-1-N16R8".to_owned(),
            description: "ESP32-S3 Wi-Fi/BLE MCU Module".to_owned(),
            package: "SMD_MODULE".to_owned(),
            mount_type: BomMountType::Smt,
            supplier: "DigiKey / LCSC".to_owned(),
            supplier_pn: "1965-ESP32-S3-WROOM-1-N16R8CT-ND / C2913202".to_owned(),
            dnp: false,
            remarks: String::new(),
        },
        BomRow {
            line_number: 2,
            designators: vec!["U2".to_owned()],
            manufacturer: "Analog Devices".to_owned(),
            mpn: "MAX98357AETE+T".to_owned(),
            description: "I2S Class-D Audio Amplifier".to_owned(),
            package: "TQFN-16".to_owned(),
            mount_type: BomMountType::Smt,
            supplier: "DigiKey / Mouser".to_owned(),
            supplier_pn: "MAX98357AETE+TCT-ND / 700-MAX98357AETE+T".to_owned(),
            dnp: false,
            remarks: String::new(),
        },
        BomRow {
            line_number: 3,
            designators: vec!["J1".to_owned()],
            manufacturer: "GCT".to_owned(),
            mpn: "USB4105-GF-A".to_owned(),
            description: "USB 2.0 Type-C Receptacle".to_owned(),
            package: "USB-C-16P".to_owned(),
            mount_type: BomMountType::Hybrid,
            supplier: "DigiKey / Mouser".to_owned(),
            supplier_pn: "2073-USB4105-GF-ACT-ND / 640-USB4105-GF-A".to_owned(),
            dnp: false,
            remarks: "Paste-in-hole shield".to_owned(),
        },
        BomRow {
            line_number: 4,
            designators: vec!["J3".to_owned()],
            manufacturer: "Mill-Max".to_owned(),
            mpn: "829-22-005-20-001101".to_owned(),
            description: "5-Pin R/A Spring Pogo Header".to_owned(),
            package: "POGO-5P-THT".to_owned(),
            mount_type: BomMountType::Tht,
            supplier: "DigiKey / Mouser".to_owned(),
            supplier_pn: "ED90351-ND / 575-8292200520001101".to_owned(),
            dnp: false,
            remarks: String::new(),
        },
        BomRow {
            line_number: 5,
            designators: vec!["TP1".to_owned()],
            manufacturer: "PCB Feature".to_owned(),
            mpn: "DNP_ENIG_TEST_PAD_1P6MM".to_owned(),
            description: "Bench Recovery Pad".to_owned(),
            package: "PAD-1P6".to_owned(),
            mount_type: BomMountType::Smt,
            supplier: String::new(),
            supplier_pn: String::new(),
            dnp: true,
            remarks: "DNP".to_owned(),
        },
        BomRow {
            line_number: 6,
            designators: vec!["H1".to_owned()],
            manufacturer: "PCB Feature".to_owned(),
            mpn: "NPTH_M2_5".to_owned(),
            description: "M2.5 Mounting Hole".to_owned(),
            package: "NPTH-2P7".to_owned(),
            mount_type: BomMountType::Mechanical,
            supplier: String::new(),
            supplier_pn: String::new(),
            dnp: false,
            remarks: String::new(),
        },
        BomRow {
            line_number: 7,
            designators: vec!["FID1".to_owned()],
            manufacturer: "PCB Feature".to_owned(),
            mpn: "OPTICAL_FIDUCIAL_1P0MM".to_owned(),
            description: "Optical Fiducial".to_owned(),
            package: "FID-1P0".to_owned(),
            mount_type: BomMountType::Fiducial,
            supplier: String::new(),
            supplier_pn: String::new(),
            dnp: false,
            remarks: String::new(),
        },
    ]
}

fn valid_cpl_rows() -> Vec<CplRow> {
    vec![
        CplRow {
            designator: "J1".to_owned(),
            mid_x_mm: "21.0000".to_owned(),
            mid_y_mm: "48.0000".to_owned(),
            layer: "Top".to_owned(),
            rotation_deg: "180.0000".to_owned(),
        },
        CplRow {
            designator: "U1".to_owned(),
            mid_x_mm: "12.5000".to_owned(),
            mid_y_mm: "22.0000".to_owned(),
            layer: "Top".to_owned(),
            rotation_deg: "0.0000".to_owned(),
        },
        CplRow {
            designator: "U2".to_owned(),
            mid_x_mm: "46.0000".to_owned(),
            mid_y_mm: "18.0000".to_owned(),
            layer: "Top".to_owned(),
            rotation_deg: "90.0000".to_owned(),
        },
    ]
}

fn write_pre_exported_cam_fixture(
    staging_dir: &Path,
    prefix: &str,
    fab_notes_spec: &FabNotesSpec,
    bom_rows: &[BomRow],
    cpl_rows: &[CplRow],
) -> Result<PcbWayCamOutput, Box<dyn std::error::Error>> {
    ensure_private_dir(staging_dir)?;
    let fab_notes_text = render_fab_notes(fab_notes_spec);
    let fab_notes_bytes = fab_notes_text.as_bytes();

    let mut entries: Vec<ZipEntry> = [
        ".GTL", ".GL2", ".GL3", ".GBL", ".GTS", ".GBS", ".GTO", ".GBO", ".GTP", ".GKO",
    ]
    .iter()
    .map(|ext| ZipEntry {
        name: format!("{prefix}{ext}"),
        bytes: format!("G04 {prefix}{ext}*\nM02*\n").into_bytes(),
    })
    .collect();
    entries.push(ZipEntry {
        name: format!("{prefix}-PTH.DRL"),
        bytes: b"M48\nMETRIC\nM30\n".to_vec(),
    });
    entries.push(ZipEntry {
        name: format!("{prefix}-NPTH.DRL"),
        bytes: b"M48\nMETRIC\nM30\n".to_vec(),
    });
    entries.push(ZipEntry {
        name: "FAB-NOTES.txt".to_owned(),
        bytes: fab_notes_bytes.to_vec(),
    });
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    let zip_entries: Vec<String> = entries.iter().map(|e| e.name.clone()).collect();
    let zip_bytes = build_deterministic_flat_zip(&entries)?;

    let gerber_zip_path =
        atomic_write_private(staging_dir, format!("{prefix}-gerbers.zip"), &zip_bytes)?;
    let fab_notes_path = atomic_write_private(staging_dir, "FAB-NOTES.txt", fab_notes_bytes)?;
    let bom_csv = format_pcbway_bom_csv(bom_rows)?;
    let bom_csv_path =
        atomic_write_private(staging_dir, format!("{prefix}-BOM.csv"), bom_csv.as_bytes())?;
    let cpl_csv = format_pcbway_cpl_csv(cpl_rows);
    let cpl_csv_path =
        atomic_write_private(staging_dir, format!("{prefix}-CPL.csv"), cpl_csv.as_bytes())?;
    let assembly_top_pdf_path = atomic_write_private(
        staging_dir,
        format!("{prefix}-Assembly-Top.pdf"),
        b"%PDF-1.4\n% Top Assembly\n%%EOF\n",
    )?;
    let assembly_bottom_pdf_path = atomic_write_private(
        staging_dir,
        format!("{prefix}-Assembly-Bottom.pdf"),
        b"%PDF-1.4\n% Bottom Assembly\n%%EOF\n",
    )?;

    Ok(PcbWayCamOutput {
        gerber_zip_path,
        fab_notes_path,
        bom_csv_path,
        cpl_csv_path,
        assembly_top_pdf_path,
        assembly_bottom_pdf_path,
        schematic_pdf_path: None,
        zip_entries,
        cpl_rows: cpl_rows.to_vec(),
    })
}

fn write_mcad_fixture(
    staging_dir: &Path,
) -> Result<(PathBuf, Vec<PathBuf>), Box<dyn std::error::Error>> {
    let mcad_pcbway = staging_dir.join("mcad-pcbway");
    let step_body = b"ISO-10303-21;\nDATA;\n#10=MANIFOLD_SOLID_BREP('OwO_Part',#20);\nENDSEC;\nEND-ISO-10303-21;\n";
    let pdf_body = b"%PDF-1.4\n% 2D CNC Drawing\n%%EOF\n";

    for (dir, part) in [
        (DIR_CNC_SHELL, "OWO-V3-SHL-001"),
        (DIR_CNC_BASE, "OWO-V3-BAS-001"),
        (DIR_DIFFUSER_RIM, "OWO-V3-DIF-001"),
    ] {
        let sub = ensure_private_dir(&mcad_pcbway.join(dir))?;
        atomic_write_private(&sub, format!("{part}.step"), step_body)?;
        atomic_write_private(&sub, format!("{part}.pdf"), pdf_body)?;
    }

    let mjf_src = ensure_private_dir(&staging_dir.join("mjf-src"))?;
    let stl_path = atomic_write_private(
        &mjf_src,
        "OWO-V3-SHL-001-MJF.stl",
        b"solid owo\nendsolid owo\n",
    )?;
    let threemf_path = atomic_write_private(
        &mjf_src,
        "OWO-V3-COUPON-001.3mf",
        b"PK\x03\x04fake-3mf-payload",
    )?;

    Ok((mcad_pcbway, vec![stl_path, threemf_path]))
}

fn clean_blender_print_report() -> BlenderJobReport {
    BlenderJobReport {
        schema_version: "1.0.0".to_owned(),
        blender_version: vec![5, 2, 1],
        blender_version_string: "Blender 5.2.1".to_owned(),
        passed: true,
        imported_parts: Vec::new(),
        datum_checks: Vec::new(),
        collision_matrix: Some(CollisionMatrixReport {
            passed: true,
            total_pairs: 1,
            collision_count: 0,
            allowed_touch_count: 0,
            pairs: vec![CollisionPairReport {
                part_a: "OWO-V3-COUPON-001".to_owned(),
                part_b: "OWO-PAD-COUPON-001".to_owned(),
                colliding: false,
                allowed_touch: false,
                overlap_triangle_pairs: 0,
                min_clearance_mm: 4.5,
            }],
        }),
        usbc_sweeps: Vec::new(),
        mesh_audits: vec![
            MeshAuditReport {
                name: "OWO-V3-COUPON-001".to_owned(),
                is_watertight: true,
                non_manifold_edges: 0,
                boundary_edges: 0,
                non_manifold_verts: 0,
                non_contiguous_edges: 0,
                signed_volume_mm3: 13_668.8,
                min_wall_thickness_mm: Some(1.50),
                fdm_min_wall_mm: 0.80,
                cnc_min_wall_mm: 1.35,
                passes_fdm_wall_thickness: true,
                passes_cnc_wall_thickness: true,
                overhang_angle_deg: 45.0,
                overhang_area_mm2: 12.5,
            },
            MeshAuditReport {
                name: "OWO-PAD-COUPON-001".to_owned(),
                is_watertight: true,
                non_manifold_edges: 0,
                boundary_edges: 0,
                non_manifold_verts: 0,
                non_contiguous_edges: 0,
                signed_volume_mm3: 9_120.4,
                min_wall_thickness_mm: Some(1.20),
                fdm_min_wall_mm: 0.80,
                cnc_min_wall_mm: 1.35,
                passes_fdm_wall_thickness: true,
                passes_cnc_wall_thickness: false,
                overhang_angle_deg: 45.0,
                overhang_area_mm2: 0.0,
            },
        ],
        renders: Vec::new(),
        glb_export: None,
        stl_exports: Vec::new(),
    }
}

fn write_prebuilt_bambu_plate(
    output_dir: &Path,
) -> Result<BambuPlateReport, Box<dyn std::error::Error>> {
    ensure_private_dir(output_dir)?;
    let threemf_bytes = b"PK\x03\x04bambu-gate1-coupon-plate-3mf-bytes";
    let step_bytes = b"ISO-10303-21;\nDATA;\n#1=MANIFOLD_SOLID_BREP('Coupon1',#2);\n#3=MANIFOLD_SOLID_BREP('Coupon2',#4);\nENDSEC;\nEND-ISO-10303-21;\n";

    let output_3mf = atomic_write_private(output_dir, "gate1-coupon-plate.3mf", threemf_bytes)?;
    let output_step = atomic_write_private(output_dir, "gate1-coupon-plate.step", step_bytes)?;

    Ok(BambuPlateReport {
        preset: Some("gate1-coupon-plate".to_owned()),
        plate_name: "OwO Gate 1 Coupon Plate".to_owned(),
        bed_mm: [256.0, 256.0],
        margin_mm: 4.0,
        sha256_3mf: sha256_hex_bytes(threemf_bytes),
        bytes_3mf: threemf_bytes.len() as u64,
        output_3mf,
        sha256_step: sha256_hex_bytes(step_bytes),
        bytes_step: step_bytes.len() as u64,
        output_step,
        parts: vec![PlacedPlatePart {
            name: "OWO-V3-COUPON-001".to_owned(),
            part_number: "OWO-V3-COUPON-001".to_owned(),
            source_step: PathBuf::from(
                "hardware/mcad/owo-terminal/pcbway/06-dock-test-coupon/OWO-V3-COUPON-001.step",
            ),
            object_id: "1".to_owned(),
            extruder: 1,
            min_z_mm: 0.0,
            bbox_mm: PlacedBoundingBoxMm {
                min: [10.0, 10.0, 0.0],
                max: [64.0, 32.0, 22.0],
            },
        }],
    })
}

#[test]
fn sha256_matches_fips_180_4_known_test_vectors() -> TestResult {
    assert_eq!(
        sha256_hex_bytes(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex_bytes(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        sha256_hex_bytes(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
    Ok(())
}

#[test]
fn repo_release_gates_toml_initializes_gate1_issue22_and_blocks_production() -> TestResult {
    let staged = create_test_staged_dir("owo-fab-gates")?;
    seed_test_workspace(staged.path())?;
    let gates_path = default_gates_path(staged.path());
    assert_eq!(gates_path, staged.path().join("release-gates.toml"));
    let config = load_release_gates(&gates_path)?;

    assert_eq!(config.schema_version, 1);
    assert!(!config.gates.is_empty());
    let gate1 = &config.gates[0];
    assert_eq!(gate1.issue, 22);
    assert_eq!(gate1.status, GateStatus::Open);
    assert!(gate1.blocks_production_release);
    assert!(gate1.hold_banner.contains("AMOLED"));
    assert!(gate1.hold_banner.contains("COF"));
    assert!(gate1.hold_banner.contains("CES-693118"));
    assert!(gate1.hold_banner.contains("FH35C-45S-0.3SHW(50)"));
    assert!(gate1.hold_banner.contains("Pin-1"));
    assert!(gate1.hold_banner.contains("N52"));

    // Production mode aborts immediately with FabPackError::GateBlocked.
    let prod_err = evaluate_release_gates(
        &config,
        ReleaseMode::Production,
        "hardware/release-gates.toml",
    )
    .err()
    .ok_or("expected GateBlocked error in production mode")?;
    match prod_err {
        FabPackError::GateBlocked { gates } => {
            assert_eq!(gates.len(), 1);
            assert_eq!(gates[0].issue, 22);
        }
        other => return Err(format!("expected GateBlocked, got {other:?}").into()),
    }

    // Prototype mode allows packaging and returns verbatim hold banner + gate snapshot.
    let proto_eval = evaluate_release_gates(
        &config,
        ReleaseMode::Prototype,
        "hardware/release-gates.toml",
    )?;
    let banner = proto_eval
        .hold_banner
        .as_deref()
        .ok_or("expected prototype hold banner")?;
    assert!(banner.contains("FH35C-45S-0.3SHW(50)"));
    assert!(!proto_eval.snapshot.all_blocking_gates_closed);
    assert!(proto_eval.snapshot.hold_banner_applied);
    assert_eq!(
        proto_eval.snapshot.open_blocking_gate_ids,
        vec![gate1.id.clone()]
    );

    // Closed gate permits Production release with zero hold banner.
    let closed_toml = r#"
schema_version = 1
[[gates]]
id = "gate-1-caliper-freeze"
issue = 22
title = "Gate 1 closed"
status = "closed"
blocks_production_release = true
hold_banner = "HOLD"
"#;
    let closed_cfg = parse_release_gates_str(closed_toml, Path::new("release-gates.toml"))?;
    let closed_eval =
        evaluate_release_gates(&closed_cfg, ReleaseMode::Production, "release-gates.toml")?;
    assert!(closed_eval.hold_banner.is_none());
    assert!(closed_eval.snapshot.all_blocking_gates_closed);
    assert!(!closed_eval.snapshot.hold_banner_applied);
    Ok(())
}

#[test]
fn mpn_banlist_rejects_every_banned_mpn_and_allows_locked_replacements() -> TestResult {
    let banned_cases = [
        "USB2514B-AEZG",
        "usb2514b-aezg",
        "TPS2553-1DBVR",
        "MAX98357AETE+",
        "MAX98357AETE",
        "GD25Q16ETIGR",
        "399-10-105-10-009000",
        "DRV5032FADBZR",
    ];
    for banned in banned_cases {
        assert!(
            check_banned_mpn_str(banned).is_some(),
            "expected banned MPN `{banned}` to be rejected"
        );
        let mut rows = valid_bom_rows();
        rows[0].mpn = banned.to_owned();
        let err = check_banned_mpns(&rows)
            .err()
            .ok_or_else(|| format!("expected BannedMpnDetected for `{banned}`"))?;
        assert!(
            matches!(err, FabPackError::BannedMpnDetected { .. }),
            "unexpected error variant for `{banned}`: {err:?}"
        );
    }

    let allowed_cases = [
        "USB2514B-AEZC",
        "USB2514BI-AEZG",
        "TPS2553DBVR",
        "MAX98357AETE+T",
        "GD25Q16ESIGR",
        "399-10-105-10-008000",
        "829-22-005-20-001101",
    ];
    for allowed in allowed_cases {
        assert!(
            check_banned_mpn_str(allowed).is_none(),
            "locked replacement MPN `{allowed}` must NOT be banned"
        );
    }
    check_banned_mpns(&valid_bom_rows())?;
    Ok(())
}

#[test]
fn negation_aware_black_and_gold_finish_lock_enforces_positive_and_negated_rules() -> TestResult {
    // Canonical rendered FAB-NOTES passes.
    let canonical = render_fab_notes(&FabNotesSpec::owo_terminal_v3("V3-EVT1"));
    validate_black_and_gold_finish(&canonical, "FAB-NOTES.txt")?;

    // Valid phrasing variants with prohibitions and non-mask "Green" references pass.
    let valid_variants = [
        "Surface Finish: ENIG 2 µin immersion gold (RoHS, no HASL)\n\
         Solder Mask: Matte-Black LPI (top & bottom, no green)\n\
         Silkscreen: White (top & bottom)\n",
        "Surface Finish: ENIG (2U” Gold) — NEVER USE HASL OR GREEN SOLDER MASK\n\
         Solder Mask: Matte Black (not standard green)\n\
         Silkscreen: White\n",
        "Surface Finish: ENIG 2 µ\" Gold, HASL not allowed\n\
         Solder Mask: Matte Black LPI\n\
         Silkscreen: White\n\
         LEDs: Red/Green/Blue SK6812MINI-E\n\
         Compliance: RoHS / Green lead-free\n",
        "Surface Finish: ENIG 2U\" Gold — HASL not allowed\n\
         Solder Mask: Matte Black LPI (no-clean flux ok)\n\
         Silkscreen: White\n",
    ];
    for notes in valid_variants {
        validate_black_and_gold_finish(notes, "FAB-NOTES.txt")?;
    }

    // Disallowed positive HASL / Green / wrong ENIG / missing Matte Black / missing White fail.
    let invalid_cases = [
        (
            "Surface Finish: Lead-Free HASL\nSolder Mask: Matte Black\nSilkscreen: White\n",
            "HASL",
        ),
        (
            "Surface Finish: Lead-Free HASL or ENIG (2U\" Gold)\nSolder Mask: Matte Black\nSilkscreen: White\n",
            "HASL",
        ),
        (
            "Surface Finish: ENIG (2U\" Gold)\nPanelize: No\nHASL finish\nSolder Mask: Matte Black\nSilkscreen: White\n",
            "HASL",
        ),
        (
            "Surface Finish: ENIG (2U\" Gold)\nSolder Mask: Green (top & bottom)\nSilkscreen: White\n",
            "Green",
        ),
        (
            "Surface Finish: ENIG (1U\" Gold)\nSolder Mask: Matte Black\nSilkscreen: White\n",
            "ENIG 2U\"",
        ),
        (
            "Surface Finish: ENIG (0.2U\" Gold)\nSolder Mask: Matte Black\nSilkscreen: White\n",
            "ENIG 2U\"",
        ),
        (
            "Surface Finish: ENIG (2U\" Gold)\nEnclosure: Matte Black anodized aluminum\nSolder Mask: Blue\nSilkscreen: White\n",
            "Matte Black",
        ),
        (
            "Surface Finish: ENIG (2U\" Gold)\nSolder Mask: Matte Black\nSilkscreen: Black\n",
            "White",
        ),
        (
            "Surface Finish: Do not use HASL or ENIG 2U\"\nSolder Mask: Do not apply Matte Black\nSilkscreen: Do not print White\n",
            "Matte Black",
        ),
    ];
    for (notes, expected_needle) in invalid_cases {
        let err = validate_black_and_gold_finish(notes, "FAB-NOTES.txt")
            .err()
            .ok_or_else(|| format!("expected finish lock failure for:\n{notes}"))?;
        let msg = err.to_string();
        assert!(
            msg.contains(expected_needle),
            "expected `{expected_needle}` in error `{msg}` for:\n{notes}"
        );
    }
    Ok(())
}

#[test]
fn preflight_gates_abort_on_nonzero_erc_drc_connectivity_or_lint() -> TestResult {
    let base = clean_ecad_preflight();
    verify_ecad_preflight(&base.connectivity, &base.erc, &base.drc, &base.lint)?;

    // ERC error aborts.
    let mut bad_erc = base.erc.clone();
    bad_erc.sheets.push(ErcSheetReport {
        path: "/".to_owned(),
        uuid_path: "/root".to_owned(),
        violations: vec![ErcViolation {
            violation_type: "pin_not_connected".to_owned(),
            description: "Pin unconnected".to_owned(),
            severity: "error".to_owned(),
            excluded: false,
        }],
    });
    assert!(matches!(
        verify_ecad_preflight(&base.connectivity, &bad_erc, &base.drc, &base.lint),
        Err(FabPackError::PreflightFailed { gate: "ecad", .. })
    ));

    // DRC error aborts.
    let mut bad_drc = base.drc.clone();
    bad_drc.violations.push(DrcViolation {
        violation_type: "clearance".to_owned(),
        description: "Copper clearance violation".to_owned(),
        severity: "error".to_owned(),
        excluded: false,
    });
    assert!(matches!(
        verify_ecad_preflight(&base.connectivity, &base.erc, &bad_drc, &base.lint),
        Err(FabPackError::PreflightFailed { gate: "ecad", .. })
    ));

    // Connectivity failure aborts.
    let mut bad_conn = base.connectivity.clone();
    bad_conn.passed = false;
    bad_conn.failed_rules = 1;
    assert!(matches!(
        verify_ecad_preflight(&bad_conn, &base.erc, &base.drc, &base.lint),
        Err(FabPackError::PreflightFailed { gate: "ecad", .. })
    ));

    // OwO 7-Rule lint error aborts.
    let mut bad_lint = base.lint.clone();
    bad_lint.passed = false;
    bad_lint.error_count = 2;
    assert!(matches!(
        verify_ecad_preflight(&base.connectivity, &base.erc, &base.drc, &bad_lint),
        Err(FabPackError::PreflightFailed { gate: "ecad", .. })
    ));
    Ok(())
}

#[test]
fn strict_cpl_parity_rejects_tht_dnp_missing_and_duplicates() -> TestResult {
    let bom = valid_bom_rows();
    let cpl = valid_cpl_rows();
    verify_strict_cpl_parity(&bom, &cpl)?;

    // THT designator in CPL rejected.
    let mut with_tht = cpl.clone();
    with_tht.push(CplRow {
        designator: "J3".to_owned(),
        mid_x_mm: "35.0000".to_owned(),
        mid_y_mm: "1.0000".to_owned(),
        layer: "Top".to_owned(),
        rotation_deg: "0.0000".to_owned(),
    });
    assert!(matches!(
        verify_strict_cpl_parity(&bom, &with_tht),
        Err(FabPackError::CplParityViolation { ref extra_in_cpl, .. }) if extra_in_cpl == &vec!["J3".to_owned()]
    ));

    // DNP designator in CPL rejected.
    let mut with_dnp = cpl.clone();
    with_dnp.push(CplRow {
        designator: "TP1".to_owned(),
        mid_x_mm: "5.0000".to_owned(),
        mid_y_mm: "5.0000".to_owned(),
        layer: "Bottom".to_owned(),
        rotation_deg: "0.0000".to_owned(),
    });
    assert!(matches!(
        verify_strict_cpl_parity(&bom, &with_dnp),
        Err(FabPackError::CplParityViolation { ref extra_in_cpl, .. }) if extra_in_cpl == &vec!["TP1".to_owned()]
    ));

    // Missing Hybrid designator rejected.
    let missing_hybrid: Vec<CplRow> = cpl
        .iter()
        .filter(|r| r.designator != "J1")
        .cloned()
        .collect();
    assert!(matches!(
        verify_strict_cpl_parity(&bom, &missing_hybrid),
        Err(FabPackError::CplParityViolation { ref missing_in_cpl, .. }) if missing_in_cpl == &vec!["J1".to_owned()]
    ));
    Ok(())
}

#[test]
fn pcbway_full_release_passes_validator_green_with_gate1_hold_and_sha256_manifest() -> TestResult {
    let staged = create_test_staged_dir("owo-fab-pcbway-e2e")?;
    let root = staged.path().to_path_buf();
    seed_test_workspace(&root)?;
    let gates_cfg = load_release_gates(&default_gates_path(&root))?;
    let gate_eval = evaluate_release_gates(
        &gates_cfg,
        ReleaseMode::Prototype,
        "hardware/release-gates.toml",
    )?;

    let bom_rows = valid_bom_rows();
    let cpl_rows = valid_cpl_rows();
    let fab_spec = stamp_hold_banner(
        &FabNotesSpec::owo_terminal_v3("V3-EVT1"),
        gate_eval.hold_banner.as_deref(),
    );

    let cam_staging = staged.path().join("cam-in");
    let cam_output = write_pre_exported_cam_fixture(
        &cam_staging,
        "owo-mobo-v3",
        &fab_spec,
        &bom_rows,
        &cpl_rows,
    )?;
    let (mcad_pcbway_dir, mjf_meshes) = write_mcad_fixture(staged.path())?;

    // Production mode MUST abort immediately with GateBlocked and leave output_dir absent.
    let prod_out = staged.path().join("prod-blocked");
    let prod_req = PcbWayPackRequest {
        repo_root: root.clone(),
        gates_path: None,
        release_mode: ReleaseMode::Production,
        scope: PcbWayScope::Full,
        target_name: "owo-terminal-v3".to_owned(),
        revision: "rev-a".to_owned(),
        output_dir: prod_out.clone(),
        pcb: None,
        mcad: None,
        validator_python: None,
        validator_script: None,
        validator_timeout: DEFAULT_VALIDATOR_TIMEOUT,
    };
    assert!(matches!(
        package_pcbway_release(&prod_req),
        Err(FabPackError::GateBlocked { .. })
    ));
    assert!(
        !prod_out.exists(),
        "GateBlocked must abort before creating output_dir"
    );

    // Prototype full turnkey release (01-05) passes validate_pcbway_package.py GREEN.
    let release_out = staged.path().join("release-full");
    let proto_req = PcbWayPackRequest {
        repo_root: root.clone(),
        gates_path: None,
        release_mode: ReleaseMode::Prototype,
        scope: PcbWayScope::Full,
        target_name: "owo-terminal-v3".to_owned(),
        revision: "rev-a".to_owned(),
        output_dir: release_out.clone(),
        pcb: Some(PcbPackInput {
            prefix: "owo-mobo-v3".to_owned(),
            fab_notes: FabNotesSpec::owo_terminal_v3("V3-EVT1"),
            bom_rows: bom_rows.clone(),
            preflight: clean_ecad_preflight(),
            cam_source: PcbCamSource::PreExported(cam_output.clone()),
        }),
        mcad: Some(McadPackSource::PreBuiltDir {
            mcad_pcbway_dir: mcad_pcbway_dir.clone(),
            mjf_mesh_paths: mjf_meshes.clone(),
        }),
        validator_python: None,
        validator_script: Some(root.join(DEFAULT_PCBWAY_VALIDATOR_RELPATH)),
        validator_timeout: DEFAULT_VALIDATOR_TIMEOUT,
    };

    let report = package_pcbway_release(&proto_req)?;
    assert!(report.validator_passed);
    assert!(report.validator_stdout.contains("GREEN:"));
    assert!(report.gate_snapshot.hold_banner_applied);
    assert!(!report.gate_snapshot.all_blocking_gates_closed);
    assert!(report.manifest_path.is_file());

    // Confirm all 01-05 directories exist and zero top-level ZIPs exist.
    for dir in [
        DIR_PCB_PCBA,
        DIR_CNC_SHELL,
        DIR_CNC_BASE,
        DIR_DIFFUSER_RIM,
        DIR_MJF_PROTOTYPE,
    ] {
        assert!(release_out.join(dir).is_dir(), "missing {dir}");
    }
    for entry in fs::read_dir(&release_out)? {
        let path = entry?.path();
        assert!(
            path.extension().and_then(|e| e.to_str()) != Some("zip"),
            "unexpected top-level ZIP: {}",
            path.display()
        );
    }

    // Confirm verbatim Gate 1 #22 banner in standalone FAB-NOTES.txt.
    let fab_text = fs::read_to_string(release_out.join(DIR_PCB_PCBA).join("FAB-NOTES.txt"))?;
    assert!(fab_text.contains("GATE 1 (#22)"));
    assert!(fab_text.contains("FH35C-45S-0.3SHW(50)"));

    // Verify every SHA-256 entry in release-manifest.json against disk bytes!
    let manifest_raw = fs::read_to_string(&report.manifest_path)?;
    let parsed_manifest: ReleaseManifest = serde_json::from_str(&manifest_raw)?;
    assert_eq!(parsed_manifest.bundle_kind, BundleKind::PcbWayTurnkey);
    assert!(!parsed_manifest.files.is_empty());
    for file_entry in &parsed_manifest.files {
        let full_path = release_out.join(&file_entry.relpath);
        let (actual_bytes, actual_sha) = sha256_hex_file(&full_path)?;
        assert_eq!(actual_bytes, file_entry.bytes);
        assert_eq!(actual_sha, file_entry.sha256);
    }

    // Also verify --pcb-only and --mjf-only scopes pass validate_pcbway_package.py GREEN.
    let pcb_only_out = staged.path().join("release-pcb-only");
    let pcb_only_report = package_pcbway_release(&PcbWayPackRequest {
        repo_root: root.clone(),
        gates_path: None,
        release_mode: ReleaseMode::Prototype,
        scope: PcbWayScope::PcbOnly,
        target_name: "owo-terminal-v3".to_owned(),
        revision: "rev-a".to_owned(),
        output_dir: pcb_only_out,
        pcb: Some(PcbPackInput {
            prefix: "owo-mobo-v3".to_owned(),
            fab_notes: FabNotesSpec::owo_terminal_v3("V3-EVT1"),
            bom_rows,
            preflight: clean_ecad_preflight(),
            cam_source: PcbCamSource::PreExported(cam_output),
        }),
        mcad: None,
        validator_python: None,
        validator_script: None,
        validator_timeout: DEFAULT_VALIDATOR_TIMEOUT,
    })?;
    assert!(pcb_only_report.validator_passed);

    let mjf_only_out = staged.path().join("release-mjf-only");
    let mjf_only_report = package_pcbway_release(&PcbWayPackRequest {
        repo_root: root,
        gates_path: None,
        release_mode: ReleaseMode::Prototype,
        scope: PcbWayScope::MjfOnly,
        target_name: "owo-terminal-v3".to_owned(),
        revision: "rev-a".to_owned(),
        output_dir: mjf_only_out,
        pcb: None,
        mcad: Some(McadPackSource::PreBuiltDir {
            mcad_pcbway_dir,
            mjf_mesh_paths: mjf_meshes,
        }),
        validator_python: None,
        validator_script: None,
        validator_timeout: DEFAULT_VALIDATOR_TIMEOUT,
    })?;
    assert!(mjf_only_report.validator_passed);
    Ok(())
}

#[test]
fn bambu_blender_gates_enforce_manifold_wall_thickness_overhang_and_bvh() -> TestResult {
    let base = clean_blender_print_report();
    let summary = verify_bambu_blender_preflight(&base, &BambuPrintGateThresholds::default())?;
    assert_eq!(summary.audited_part_count, 2);
    assert_eq!(summary.bvh_collision_count, 0);
    assert_eq!(summary.worst_min_wall_thickness_mm, Some(1.20));

    // Non-manifold / non-watertight fails.
    let mut non_manifold = base.clone();
    non_manifold.mesh_audits[0].is_watertight = false;
    non_manifold.mesh_audits[0].non_manifold_edges = 3;
    assert!(matches!(
        verify_bambu_blender_preflight(&non_manifold, &BambuPrintGateThresholds::default()),
        Err(FabPackError::PreflightFailed {
            gate: "blender_printability",
            ..
        })
    ));

    // Thin FDM wall (< 0.80 mm) fails.
    let mut thin_wall = base.clone();
    thin_wall.mesh_audits[1].min_wall_thickness_mm = Some(0.62);
    thin_wall.mesh_audits[1].passes_fdm_wall_thickness = false;
    assert!(matches!(
        verify_bambu_blender_preflight(&thin_wall, &BambuPrintGateThresholds::default()),
        Err(FabPackError::PreflightFailed {
            gate: "blender_printability",
            ..
        })
    ));

    // BVH collision fails.
    let mut colliding = base.clone();
    if let Some(matrix) = colliding.collision_matrix.as_mut() {
        matrix.passed = false;
        matrix.collision_count = 1;
        matrix.pairs[0].colliding = true;
    }
    assert!(matches!(
        verify_bambu_blender_preflight(&colliding, &BambuPrintGateThresholds::default()),
        Err(FabPackError::PreflightFailed {
            gate: "blender_printability",
            ..
        })
    ));

    // Overhang ceiling enforcement.
    let tight_thresholds = BambuPrintGateThresholds {
        max_overhang_area_mm2: Some(5.0),
        ..BambuPrintGateThresholds::default()
    };
    assert!(matches!(
        verify_bambu_blender_preflight(&base, &tight_thresholds),
        Err(FabPackError::PreflightFailed {
            gate: "blender_printability",
            ..
        })
    ));

    // Verify exact CLI arg vector for BambuStudio slicing.
    let slice_args =
        build_bambu_studio_slice_args(Path::new("plate.3mf"), Path::new("plate-sliced.3mf"));
    assert_eq!(
        slice_args,
        vec![
            OsStr::new("--slice").to_os_string(),
            OsStr::new("0").to_os_string(),
            OsStr::new("--export-3mf").to_os_string(),
            OsStr::new("plate-sliced.3mf").to_os_string(),
            OsStr::new("plate.3mf").to_os_string(),
        ]
    );
    Ok(())
}

#[test]
fn bambu_bundle_degrades_cleanly_without_slicer_and_executes_stub_cli_when_present() -> TestResult {
    let staged = create_test_staged_dir("owo-fab-bambu-e2e")?;
    let root = staged.path().to_path_buf();
    seed_test_workspace(&root)?;

    // 1. Clean degradation when BambuStudio CLI is absent -> {"slicer_available": false}.
    let absent_out = staged.path().join("bambu-no-slicer");
    let prebuilt_absent = write_prebuilt_bambu_plate(&absent_out)?;
    let absent_report = package_bambu_bundle(&BambuBundleRequest {
        repo_root: root.clone(),
        gates_path: None,
        release_mode: ReleaseMode::Prototype,
        target_name: "gate1-coupon-plate".to_owned(),
        revision: "rev-a".to_owned(),
        output_dir: absent_out.clone(),
        blender_gate: BambuBlenderGateSource::Precomputed(clean_blender_print_report()),
        thresholds: BambuPrintGateThresholds::default(),
        plate_source: BambuPlateSource::PreBuilt(prebuilt_absent),
        slicer_discovery: BambuSlicerDiscovery::ForceAbsent,
        slicer_timeout: DEFAULT_SLICER_TIMEOUT,
    })?;

    assert!(!absent_report.slicer_available);
    assert!(absent_report.slicer_binary.is_none());
    assert!(absent_report.sliced_3mf_path.is_none());
    let report_json = fs::read_to_string(&absent_report.printability_report_path)?;
    let parsed_printability: PrintabilityReport = serde_json::from_str(&report_json)?;
    assert!(!parsed_printability.slicer_available);
    assert!(parsed_printability.passed);

    // Verify SHA-256 manifest covers .3mf, .step, and printability-report.json.
    for entry in &absent_report.manifest.files {
        let (bytes, sha) = sha256_hex_file(&absent_out.join(&entry.relpath))?;
        assert_eq!(bytes, entry.bytes);
        assert_eq!(sha, entry.sha256);
    }

    // 2. Fake executable stub via BAMBU_STUDIO_CLI seam -> executes `--slice 0 --export-3mf`.
    let stub_dir = ensure_private_dir(&staged.path().join("fake-slicer-bin"))?;
    let args_log = staged.path().join("slicer-args.log");
    let stub_script = format!(
        "#!/bin/sh\n\
         set -eu\n\
         printf '%s\\n' \"$@\" > \"{}\"\n\
         if [ \"$1\" != \"--slice\" ] || [ \"$2\" != \"0\" ] || [ \"$3\" != \"--export-3mf\" ]; then\n\
           echo \"unexpected args: $*\" >&2\n\
           exit 2\n\
         fi\n\
         out_3mf=\"$4\"\n\
         in_3mf=\"$5\"\n\
         test -f \"$in_3mf\"\n\
         printf 'PK\\003\\004sliced-gcode-3mf' > \"$out_3mf\"\n",
        args_log.display()
    );
    let stub_path = atomic_write_private(&stub_dir, "fake-bambu-studio", stub_script.as_bytes())?;
    fs::set_permissions(&stub_path, fs::Permissions::from_mode(0o700))?;

    // Verify BAMBU_STUDIO_CLI takes priority over .app and PATH in discovery seam.
    let discovered = detect_bambu_studio_cli_with_seams(
        Some(stub_path.as_os_str()),
        Path::new("/nonexistent/BambuStudio"),
        None,
    );
    assert_eq!(discovered, Some(stub_path.clone()));

    let missing_discovery = detect_bambu_studio_cli_with_seams(
        None,
        Path::new("/nonexistent/BambuStudio"),
        Some(OsStr::new("/nonexistent/bin")),
    );
    assert_eq!(missing_discovery, None);

    // Execute full package_bambu_bundle against the fake BambuStudio stub.
    let sliced_out = staged.path().join("bambu-with-slicer");
    let prebuilt_sliced = write_prebuilt_bambu_plate(&sliced_out)?;
    let sliced_report = package_bambu_bundle(&BambuBundleRequest {
        repo_root: root,
        gates_path: None,
        release_mode: ReleaseMode::Prototype,
        target_name: "gate1-coupon-plate".to_owned(),
        revision: "rev-a".to_owned(),
        output_dir: sliced_out.clone(),
        blender_gate: BambuBlenderGateSource::Precomputed(clean_blender_print_report()),
        thresholds: BambuPrintGateThresholds::default(),
        plate_source: BambuPlateSource::PreBuilt(prebuilt_sliced),
        slicer_discovery: BambuSlicerDiscovery::Explicit(stub_path.clone()),
        slicer_timeout: Duration::from_secs(30),
    })?;

    assert!(sliced_report.slicer_available);
    assert_eq!(sliced_report.slicer_binary, Some(stub_path));
    let sliced_3mf = sliced_report
        .sliced_3mf_path
        .as_ref()
        .ok_or("expected sliced_3mf_path")?;
    assert!(sliced_3mf.is_file());

    // Confirm stub received exact `--slice 0 --export-3mf <out> <in>` args.
    let recorded_args: Vec<String> = fs::read_to_string(&args_log)?
        .lines()
        .map(ToOwned::to_owned)
        .collect();
    assert_eq!(recorded_args.len(), 5);
    assert_eq!(recorded_args[0], "--slice");
    assert_eq!(recorded_args[1], "0");
    assert_eq!(recorded_args[2], "--export-3mf");
    assert_eq!(PathBuf::from(&recorded_args[3]), *sliced_3mf);
    assert_eq!(
        PathBuf::from(&recorded_args[4]),
        sliced_out.join("gate1-coupon-plate.3mf")
    );

    // Confirm release-manifest.json includes the sliced .3mf with matching SHA-256!
    assert!(
        sliced_report
            .manifest
            .files
            .iter()
            .any(|f| f.relpath == "gate1-coupon-plate-sliced.3mf"),
        "expected sliced .3mf in release-manifest.json"
    );
    for entry in &sliced_report.manifest.files {
        let (bytes, sha) = sha256_hex_file(&sliced_out.join(&entry.relpath))?;
        assert_eq!(bytes, entry.bytes);
        assert_eq!(sha, entry.sha256);
    }

    // Confirm Production mode blocks Bambu bundle while Gate 1 #22 is open.
    let prod_bambu_out = staged.path().join("bambu-prod-blocked");
    let prod_bambu_err = package_bambu_bundle(&BambuBundleRequest {
        repo_root: staged.path().to_path_buf(),
        gates_path: None,
        release_mode: ReleaseMode::Production,
        target_name: "gate1-coupon-plate".to_owned(),
        revision: "rev-a".to_owned(),
        output_dir: prod_bambu_out.clone(),
        blender_gate: BambuBlenderGateSource::Precomputed(clean_blender_print_report()),
        thresholds: BambuPrintGateThresholds::default(),
        plate_source: BambuPlateSource::PreBuilt(write_prebuilt_bambu_plate(
            &staged.path().join("unused-plate"),
        )?),
        slicer_discovery: BambuSlicerDiscovery::ForceAbsent,
        slicer_timeout: DEFAULT_SLICER_TIMEOUT,
    })
    .err()
    .ok_or("expected GateBlocked on production Bambu bundle")?;
    assert!(matches!(prod_bambu_err, FabPackError::GateBlocked { .. }));
    assert!(!prod_bambu_out.exists());
    Ok(())
}

#[test]
fn bambu_bundle_auto_detects_bambu_studio_cli_from_env_and_slices_end_to_end() -> TestResult {
    const CHILD_MARKER_ENV: &str = "OWO_FAB_PACK_BAMBU_ENV_TEST_CHILD";

    if std::env::var_os(CHILD_MARKER_ENV).is_some() {
        let root = PathBuf::from(
            std::env::var_os("OWO_FAB_PACK_BAMBU_ENV_WS_DIR")
                .ok_or("missing child workspace dir env")?,
        );
        let out_dir = PathBuf::from(
            std::env::var_os("OWO_FAB_PACK_BAMBU_ENV_OUT_DIR")
                .ok_or("missing child output dir env")?,
        );
        let prebuilt = write_prebuilt_bambu_plate(&out_dir)?;
        let report = package_bambu_bundle(&BambuBundleRequest {
            repo_root: root,
            gates_path: None,
            release_mode: ReleaseMode::Prototype,
            target_name: "gate1-coupon-plate".to_owned(),
            revision: "rev-a".to_owned(),
            output_dir: out_dir,
            blender_gate: BambuBlenderGateSource::Precomputed(clean_blender_print_report()),
            thresholds: BambuPrintGateThresholds::default(),
            plate_source: BambuPlateSource::PreBuilt(prebuilt),
            slicer_discovery: BambuSlicerDiscovery::AutoDetect,
            slicer_timeout: Duration::from_secs(30),
        })?;
        assert!(report.slicer_available);
        assert!(report.sliced_3mf_path.is_some());
        return Ok(());
    }

    let staged = create_test_staged_dir("owo-fab-bambu-env")?;
    seed_test_workspace(staged.path())?;
    let stub_dir = ensure_private_dir(&staged.path().join("bin"))?;
    let args_log = staged.path().join("env-slicer-args.log");
    let stub_script = format!(
        "#!/bin/sh\n\
         set -eu\n\
         printf '%s\\n' \"$@\" > \"{}\"\n\
         test \"$1\" = \"--slice\" && test \"$2\" = \"0\" && test \"$3\" = \"--export-3mf\"\n\
         printf 'PK\\003\\004env-sliced-3mf' > \"$4\"\n",
        args_log.display()
    );
    let stub_path = atomic_write_private(&stub_dir, "bambu-stub", stub_script.as_bytes())?;
    fs::set_permissions(&stub_path, fs::Permissions::from_mode(0o700))?;

    let child_out = staged.path().join("child-bundle");
    let exe = std::env::current_exe()?;
    let status = std::process::Command::new(exe)
        .args([
            "--exact",
            "bambu_bundle_auto_detects_bambu_studio_cli_from_env_and_slices_end_to_end",
            "--nocapture",
        ])
        .env(CHILD_MARKER_ENV, "1")
        .env("OWO_FAB_PACK_BAMBU_ENV_WS_DIR", staged.path())
        .env("OWO_FAB_PACK_BAMBU_ENV_OUT_DIR", &child_out)
        .env(owo_fab_pack::ENV_BAMBU_STUDIO_CLI, &stub_path)
        .status()?;
    assert!(
        status.success(),
        "child BAMBU_STUDIO_CLI test failed: {status}"
    );

    let recorded_args: Vec<String> = fs::read_to_string(&args_log)?
        .lines()
        .map(ToOwned::to_owned)
        .collect();
    assert_eq!(recorded_args[0], "--slice");
    assert_eq!(recorded_args[1], "0");
    assert_eq!(recorded_args[2], "--export-3mf");
    assert!(child_out.join("gate1-coupon-plate-sliced.3mf").is_file());
    Ok(())
}

#[test]
fn layout_checks_reject_top_level_zip_zero_byte_files_and_multi_body_cnc_step() -> TestResult {
    let staged = create_test_staged_dir("owo-fab-layout")?;
    let root = staged.path().to_path_buf();
    seed_test_workspace(&root)?;

    // Top-level ZIP rejected by manifest collector.
    let bad_zip_dir = ensure_private_dir(&staged.path().join("has-top-zip"))?;
    atomic_write_private(&bad_zip_dir, "forbidden-top.zip", b"PK\x03\x04")?;
    assert!(matches!(
        owo_fab_pack::collect_bundle_files(&bad_zip_dir, true),
        Err(FabPackError::PackageLayoutViolation { .. })
    ));

    // Zero-byte file rejected by manifest collector.
    let zero_dir = ensure_private_dir(&staged.path().join("has-zero-byte"))?;
    atomic_write_private(&zero_dir, "empty.txt", b"")?;
    assert!(matches!(
        owo_fab_pack::collect_bundle_files(&zero_dir, true),
        Err(FabPackError::PackageLayoutViolation { .. })
    ));

    // Multi-body CNC STEP (2x MANIFOLD_SOLID_BREP) rejected during PCBWay packaging.
    let (mcad_pcbway_dir, mjf_meshes) = write_mcad_fixture(staged.path())?;
    let multi_body_step = b"ISO-10303-21;\nDATA;\n#1=MANIFOLD_SOLID_BREP('A',#2);\n#3=MANIFOLD_SOLID_BREP('B',#4);\nENDSEC;\nEND-ISO-10303-21;\n";
    atomic_write_private(
        &mcad_pcbway_dir.join(DIR_CNC_SHELL),
        "OWO-V3-SHL-001.step",
        multi_body_step,
    )?;

    let gates_cfg = load_release_gates(&default_gates_path(&root))?;
    let gate_eval = evaluate_release_gates(
        &gates_cfg,
        ReleaseMode::Prototype,
        "hardware/release-gates.toml",
    )?;
    let bom_rows = valid_bom_rows();
    let cpl_rows = valid_cpl_rows();
    let fab_spec = stamp_hold_banner(
        &FabNotesSpec::owo_terminal_v3("V3-EVT1"),
        gate_eval.hold_banner.as_deref(),
    );
    let cam_output = write_pre_exported_cam_fixture(
        &staged.path().join("cam-multi"),
        "owo-mobo-v3",
        &fab_spec,
        &bom_rows,
        &cpl_rows,
    )?;

    let err = package_pcbway_release(&PcbWayPackRequest {
        repo_root: root,
        gates_path: None,
        release_mode: ReleaseMode::Prototype,
        scope: PcbWayScope::Full,
        target_name: "owo-terminal-v3".to_owned(),
        revision: "rev-a".to_owned(),
        output_dir: staged.path().join("out-multi-body"),
        pcb: Some(PcbPackInput {
            prefix: "owo-mobo-v3".to_owned(),
            fab_notes: FabNotesSpec::owo_terminal_v3("V3-EVT1"),
            bom_rows,
            preflight: clean_ecad_preflight(),
            cam_source: PcbCamSource::PreExported(cam_output),
        }),
        mcad: Some(McadPackSource::PreBuiltDir {
            mcad_pcbway_dir,
            mjf_mesh_paths: mjf_meshes,
        }),
        validator_python: None,
        validator_script: None,
        validator_timeout: DEFAULT_VALIDATOR_TIMEOUT,
    })
    .err()
    .ok_or("expected PackageLayoutViolation for multi-body CNC STEP")?;
    assert!(matches!(err, FabPackError::PackageLayoutViolation { .. }));
    Ok(())
}

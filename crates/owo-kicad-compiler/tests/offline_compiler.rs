//! Offline CI TDD suite for `owo-kicad-compiler`: exact CLI flag vectors, `RefilledBoard` witness
//! and SHA-256 freshness enforcement, multi-sheet read-only DRC staging, `.GL2`/`.GL3` Gerber
//! normalization + deterministic flat ZIP (with CRC-32 parity) + byte-identical `FAB-NOTES.txt`,
//! Hybrid `USB4105-GF-A` CPL retention vs THT/DNP exclusion, noisy-stderr mock executable + exit
//! code `5` parsing, process-wide mutex serialization, and timeout kill.

use std::collections::BTreeMap;
use std::error::Error;
use std::ffi::OsString;
use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Duration;

use owo_cad_fs::{CadFsError, StagedTempDir, atomic_write_private, resolve_staging_root};
use owo_kicad_compiler::{
    AssemblySide, BomExportOptions, BomMountType, BomRow, DEFAULT_MACOS_KICAD_CLI, DrcReport,
    DrcViolation, ENV_OWO_KICAD_CLI, FabNotesSpec, KicadCompilerError, KicadRunner,
    KicadRunnerConfig, RenderBoardOptions, RenderQuality, RenderSide, ZipEntry,
    build_deterministic_flat_zip, build_export_bom_args, build_export_drill_args,
    build_export_gerbers_args, build_export_glb_args, build_export_ipcd356_args,
    build_export_pcb_assembly_pdf_args, build_export_pos_args, build_export_sch_pdf_args,
    build_export_stats_args, build_export_step_args, build_pcb_drc_args, build_render_board_args,
    build_sch_erc_args, build_sch_netlist_args, format_pcbway_bom_csv, format_pcbway_cpl_csv,
    map_gerber_filename_to_pcbway, normalize_cpl_from_bom, normalize_gerber_and_drill_dir,
    parse_kicad_version, render_fab_notes, resolve_kicad_cli_with_seams,
};

/// Shared result alias for integration tests (`RULE-025`, zero `unwrap`/`expect`).
type TestResult = Result<(), Box<dyn Error>>;

/// Returns the `hardware/cad-mcp` workspace root derived strictly from `CARGO_MANIFEST_DIR`.
fn workspace_root() -> Result<PathBuf, Box<dyn Error>> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .ok_or("CARGO_MANIFEST_DIR missing workspace parent")?;
    Ok(root.to_path_buf())
}

/// Converts an `OsString` argument slice into UTF-8 `String`s for exact CLI flag assertions.
fn args_to_strings(args: &[OsString]) -> Vec<String> {
    args.iter()
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect()
}

/// Writes an executable POSIX shell mock script (`0o700`) inside `dir` and returns its path.
fn write_mock_script(dir: &Path, filename: &str, body: &str) -> Result<PathBuf, Box<dyn Error>> {
    let path = atomic_write_private(dir, filename, body.as_bytes())?;
    fs::set_permissions(&path, Permissions::from_mode(0o700))?;
    Ok(path)
}

/// Computes an independent reference IEEE 802.3 CRC-32 checksum for verifying ZIP headers offline.
fn reference_crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFF_u32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// Parsed ZIP entry verified against both local and central headers and IEEE CRC-32.
struct VerifiedZipEntry {
    /// Verified IEEE 802.3 CRC-32 checksum.
    crc32: u32,
    /// Extracted payload bytes.
    bytes: Vec<u8>,
}

/// Parses a PKZIP Stored archive's central directory entries into verified entries,
/// checking local-header vs central-directory parity and IEEE CRC-32 checksums.
fn parse_and_verify_stored_zip(
    zip_bytes: &[u8],
) -> Result<BTreeMap<String, VerifiedZipEntry>, Box<dyn Error>> {
    if zip_bytes.len() < 22 {
        return Err("ZIP too short for EOCD".into());
    }
    let eocd_pos = zip_bytes
        .windows(4)
        .rposition(|window| window == b"PK\x05\x06")
        .ok_or("missing ZIP EOCD signature")?;
    let entry_count =
        u16::from_le_bytes([zip_bytes[eocd_pos + 10], zip_bytes[eocd_pos + 11]]) as usize;
    let cd_offset = u32::from_le_bytes([
        zip_bytes[eocd_pos + 16],
        zip_bytes[eocd_pos + 17],
        zip_bytes[eocd_pos + 18],
        zip_bytes[eocd_pos + 19],
    ]) as usize;

    let mut entries = BTreeMap::new();
    let mut cursor = cd_offset;
    for _ in 0..entry_count {
        if &zip_bytes[cursor..cursor + 4] != b"PK\x01\x02" {
            return Err("invalid central directory signature".into());
        }
        let method = u16::from_le_bytes([zip_bytes[cursor + 10], zip_bytes[cursor + 11]]);
        if method != 0 {
            return Err(format!("expected Stored method 0, got {method}").into());
        }
        let cd_crc = u32::from_le_bytes([
            zip_bytes[cursor + 16],
            zip_bytes[cursor + 17],
            zip_bytes[cursor + 18],
            zip_bytes[cursor + 19],
        ]);
        let comp_size = u32::from_le_bytes([
            zip_bytes[cursor + 20],
            zip_bytes[cursor + 21],
            zip_bytes[cursor + 22],
            zip_bytes[cursor + 23],
        ]) as usize;
        let uncomp_size = u32::from_le_bytes([
            zip_bytes[cursor + 24],
            zip_bytes[cursor + 25],
            zip_bytes[cursor + 26],
            zip_bytes[cursor + 27],
        ]) as usize;
        if comp_size != uncomp_size {
            return Err("Stored entry compressed/uncompressed sizes differ".into());
        }
        let name_len =
            u16::from_le_bytes([zip_bytes[cursor + 28], zip_bytes[cursor + 29]]) as usize;
        let extra_len =
            u16::from_le_bytes([zip_bytes[cursor + 30], zip_bytes[cursor + 31]]) as usize;
        let comment_len =
            u16::from_le_bytes([zip_bytes[cursor + 32], zip_bytes[cursor + 33]]) as usize;
        let lfh_offset = u32::from_le_bytes([
            zip_bytes[cursor + 42],
            zip_bytes[cursor + 43],
            zip_bytes[cursor + 44],
            zip_bytes[cursor + 45],
        ]) as usize;
        let name = String::from_utf8(zip_bytes[cursor + 46..cursor + 46 + name_len].to_vec())?;
        cursor += 46 + name_len + extra_len + comment_len;

        if &zip_bytes[lfh_offset..lfh_offset + 4] != b"PK\x03\x04" {
            return Err("invalid local file header signature".into());
        }
        let lfh_crc = u32::from_le_bytes([
            zip_bytes[lfh_offset + 14],
            zip_bytes[lfh_offset + 15],
            zip_bytes[lfh_offset + 16],
            zip_bytes[lfh_offset + 17],
        ]);
        let lfh_size = u32::from_le_bytes([
            zip_bytes[lfh_offset + 18],
            zip_bytes[lfh_offset + 19],
            zip_bytes[lfh_offset + 20],
            zip_bytes[lfh_offset + 21],
        ]) as usize;
        let lfh_name_len =
            u16::from_le_bytes([zip_bytes[lfh_offset + 26], zip_bytes[lfh_offset + 27]]) as usize;
        let lfh_extra_len =
            u16::from_le_bytes([zip_bytes[lfh_offset + 28], zip_bytes[lfh_offset + 29]]) as usize;
        let lfh_name =
            String::from_utf8(zip_bytes[lfh_offset + 30..lfh_offset + 30 + lfh_name_len].to_vec())?;
        if lfh_name != name || lfh_crc != cd_crc || lfh_size != comp_size {
            return Err(format!("local vs central header mismatch for {name}").into());
        }
        let data_start = lfh_offset + 30 + lfh_name_len + lfh_extra_len;
        let payload = zip_bytes[data_start..data_start + comp_size].to_vec();
        let computed_crc = reference_crc32(&payload);
        if computed_crc != cd_crc {
            return Err(format!(
                "CRC-32 mismatch for {name}: header={cd_crc:#x}, computed={computed_crc:#x}"
            )
            .into());
        }
        entries.insert(
            name,
            VerifiedZipEntry {
                crc32: cd_crc,
                bytes: payload,
            },
        );
    }

    Ok(entries)
}

#[test]
fn binary_resolution_respects_precedence_and_fails_closed_on_bad_override() -> TestResult {
    let resolved_override = resolve_kicad_cli_with_seams(
        |key| {
            if key == ENV_OWO_KICAD_CLI {
                Some(OsString::from("/opt/custom/kicad-cli"))
            } else {
                None
            }
        },
        |path| path == Path::new("/opt/custom/kicad-cli"),
    )?;
    assert_eq!(resolved_override, PathBuf::from("/opt/custom/kicad-cli"));

    // Explicit override pointing to a missing executable must fail closed (never silently fall back).
    let bad_override = resolve_kicad_cli_with_seams(
        |key| {
            if key == ENV_OWO_KICAD_CLI {
                Some(OsString::from("/nonexistent/kicad-cli"))
            } else {
                None
            }
        },
        |path| path == Path::new(DEFAULT_MACOS_KICAD_CLI),
    );
    assert!(matches!(
        bad_override,
        Err(KicadCompilerError::BinaryNotFound { .. })
    ));

    // macOS bundle path takes precedence over PATH when override is unset.
    let macos_fallback = resolve_kicad_cli_with_seams(
        |key| {
            if key == "PATH" {
                Some(OsString::from("/usr/local/bin"))
            } else {
                None
            }
        },
        |path| {
            path == Path::new(DEFAULT_MACOS_KICAD_CLI)
                || path == Path::new("/usr/local/bin/kicad-cli")
        },
    )?;
    assert_eq!(macos_fallback, PathBuf::from(DEFAULT_MACOS_KICAD_CLI));

    // PATH fallback works when macOS bundle is absent.
    let path_fallback = resolve_kicad_cli_with_seams(
        |key| {
            if key == "PATH" {
                Some(OsString::from("/opt/homebrew/bin:/usr/local/bin"))
            } else {
                None
            }
        },
        |path| path == Path::new("/usr/local/bin/kicad-cli"),
    )?;
    assert_eq!(path_fallback, PathBuf::from("/usr/local/bin/kicad-cli"));
    Ok(())
}

#[test]
fn version_parser_accepts_kicad_10_and_rejects_other_majors() -> TestResult {
    let v = parse_kicad_version("10.0.8\n")?;
    assert_eq!((v.major, v.minor, v.patch), (10, 0, 8));

    let v_rc = parse_kicad_version("10.1.2-rc1\n")?;
    assert_eq!((v_rc.major, v_rc.minor, v_rc.patch), (10, 1, 2));

    assert!(matches!(
        parse_kicad_version("9.0.4\n"),
        Err(KicadCompilerError::UnsupportedVersion {
            required_major: 10,
            ..
        })
    ));
    assert!(matches!(
        parse_kicad_version("11.0.0\n"),
        Err(KicadCompilerError::UnsupportedVersion {
            required_major: 10,
            ..
        })
    ));
    assert!(matches!(
        parse_kicad_version(""),
        Err(KicadCompilerError::UnsupportedVersion { .. })
    ));
    Ok(())
}

#[test]
fn exact_cli_flag_vectors_and_report_helpers_enforce_invariants() -> TestResult {
    let sch = Path::new("board.kicad_sch");
    let pcb = Path::new("board.kicad_pcb");
    let out_json = Path::new("out.json");
    let out_dir = Path::new("cam-out");

    let erc_args = args_to_strings(&build_sch_erc_args(sch, out_json));
    assert_eq!(
        erc_args,
        vec![
            "sch",
            "erc",
            "--severity-all",
            "--format",
            "json",
            "--units",
            "mm",
            "-o",
            "out.json",
            "board.kicad_sch",
        ]
    );

    let netlist_args = args_to_strings(&build_sch_netlist_args(sch, Path::new("board.net")));
    assert_eq!(
        netlist_args,
        vec![
            "sch",
            "export",
            "netlist",
            "--format",
            "kicadsexpr",
            "-o",
            "board.net",
            "board.kicad_sch",
        ]
    );

    let drc_readonly = args_to_strings(&build_pcb_drc_args(pcb, out_json, false));
    assert!(drc_readonly.contains(&"--refill-zones".to_owned()));
    assert!(!drc_readonly.contains(&"--save-board".to_owned()));
    assert!(drc_readonly.contains(&"--schematic-parity".to_owned()));
    assert!(drc_readonly.contains(&"--all-track-errors".to_owned()));
    assert!(drc_readonly.contains(&"--severity-all".to_owned()));
    assert!(drc_readonly.windows(2).any(|w| w == ["--format", "json"]));
    assert!(drc_readonly.windows(2).any(|w| w == ["--units", "mm"]));

    let drc_save = args_to_strings(&build_pcb_drc_args(pcb, out_json, true));
    assert!(drc_save.contains(&"--refill-zones".to_owned()));
    assert!(drc_save.contains(&"--save-board".to_owned()));

    let gerber_args = args_to_strings(&build_export_gerbers_args(pcb, out_dir));
    assert!(gerber_args.contains(&"--no-protel-ext".to_owned()));
    assert!(gerber_args.contains(&"--use-drill-file-origin".to_owned()));
    assert!(gerber_args.windows(2).any(|w| w == ["--precision", "6"]));
    assert!(gerber_args.contains(&"--subtract-soldermask".to_owned()));
    assert!(gerber_args.contains(&"--no-x2".to_owned()));
    assert!(gerber_args.contains(&"--check-zones".to_owned()));
    assert!(gerber_args.windows(2).any(|w| {
        w == [
            "-l",
            "F.Cu,In1.Cu,In2.Cu,B.Cu,F.Mask,B.Mask,F.Silkscreen,B.Silkscreen,F.Paste,B.Paste,Edge.Cuts",
        ]
    }));

    let drill_args = args_to_strings(&build_export_drill_args(pcb, out_dir));
    assert!(drill_args.windows(2).any(|w| w == ["--format", "excellon"]));
    assert!(
        drill_args
            .windows(2)
            .any(|w| w == ["--drill-origin", "plot"])
    );
    assert!(
        drill_args
            .windows(2)
            .any(|w| w == ["--excellon-units", "mm"])
    );
    assert!(
        drill_args
            .windows(2)
            .any(|w| w == ["--excellon-zeros-format", "decimal"])
    );
    assert!(
        drill_args
            .windows(2)
            .any(|w| w == ["--excellon-oval-format", "alternate"])
    );
    assert!(drill_args.contains(&"--excellon-separate-th".to_owned()));
    assert!(drill_args.contains(&"--generate-report".to_owned()));

    let pos_args = args_to_strings(&build_export_pos_args(pcb, Path::new("pos.csv")));
    assert!(pos_args.windows(2).any(|w| w == ["--format", "csv"]));
    assert!(pos_args.windows(2).any(|w| w == ["--units", "mm"]));
    assert!(pos_args.windows(2).any(|w| w == ["--side", "both"]));
    assert!(pos_args.contains(&"--use-drill-file-origin".to_owned()));
    assert!(pos_args.contains(&"--exclude-dnp".to_owned()));
    // CRITICAL: `--smd-only` and `--exclude-fp-th` drop Hybrid parts like GCT USB4105-GF-A.
    assert!(!pos_args.contains(&"--smd-only".to_owned()));
    assert!(!pos_args.contains(&"--exclude-fp-th".to_owned()));

    let step_args = args_to_strings(&build_export_step_args(pcb, Path::new("board.step")));
    for required in [
        "--subst-models",
        "--drill-origin",
        "--no-dnp",
        "--include-tracks",
        "--include-pads",
        "--include-zones",
    ] {
        assert!(
            step_args.contains(&required.to_owned()),
            "STEP args missing {required}"
        );
    }

    let glb_args = args_to_strings(&build_export_glb_args(pcb, Path::new("board.glb")));
    for required in [
        "--subst-models",
        "--drill-origin",
        "--no-dnp",
        "--include-tracks",
        "--include-pads",
        "--include-zones",
        "--include-soldermask",
        "--include-silkscreen",
        "--cut-vias-in-body",
    ] {
        assert!(
            glb_args.contains(&required.to_owned()),
            "GLB args missing {required}"
        );
    }

    let render_args = args_to_strings(&build_render_board_args(
        pcb,
        Path::new("top.png"),
        &RenderBoardOptions {
            side: RenderSide::Top,
            quality: RenderQuality::High,
            ..RenderBoardOptions::default()
        },
    ));
    assert!(render_args.starts_with(&["pcb".to_owned(), "render".to_owned()]));
    assert!(render_args.contains(&"--use-board-stackup-colors".to_owned()));

    // Render options validation catches zero dimensions, NaN/non-positive zoom, and bad backgrounds.
    assert!(matches!(
        RenderBoardOptions {
            width: 0,
            ..RenderBoardOptions::default()
        }
        .validate(),
        Err(KicadCompilerError::InvalidInput { .. })
    ));
    assert!(matches!(
        RenderBoardOptions {
            zoom: Some(f64::NAN),
            ..RenderBoardOptions::default()
        }
        .validate(),
        Err(KicadCompilerError::InvalidInput { .. })
    ));
    assert!(matches!(
        RenderBoardOptions {
            background: "neon".to_owned(),
            ..RenderBoardOptions::default()
        }
        .validate(),
        Err(KicadCompilerError::InvalidInput { .. })
    ));

    // `unconnected_count` ignores items excluded via `excluded: true` OR `severity: "exclusion"|"ignore"`.
    let drc_report = DrcReport {
        source: "board.kicad_pcb".to_owned(),
        kicad_version: "10.0.8".to_owned(),
        coordinate_units: "mm".to_owned(),
        violations: Vec::new(),
        unconnected_items: vec![
            DrcViolation {
                violation_type: "unconnected_items".to_owned(),
                description: "Real missing connection".to_owned(),
                severity: "error".to_owned(),
                excluded: false,
            },
            DrcViolation {
                violation_type: "unconnected_items".to_owned(),
                description: "Severity-excluded item".to_owned(),
                severity: "exclusion".to_owned(),
                excluded: false,
            },
            DrcViolation {
                violation_type: "unconnected_items".to_owned(),
                description: "Severity-ignored item".to_owned(),
                severity: "ignore".to_owned(),
                excluded: false,
            },
        ],
        schematic_parity: Vec::new(),
    };
    assert_eq!(drc_report.unconnected_count(), 1);
    assert_eq!(drc_report.error_count(), 1);

    let stats_args = args_to_strings(&build_export_stats_args(pcb, out_json));
    assert!(stats_args.windows(2).any(|w| w == ["--format", "json"]));
    assert!(stats_args.windows(2).any(|w| w == ["--units", "mm"]));

    let ipc_args = args_to_strings(&build_export_ipcd356_args(pcb, Path::new("board.d356")));
    assert_eq!(
        ipc_args,
        vec![
            "pcb",
            "export",
            "ipcd356",
            "-o",
            "board.d356",
            "board.kicad_pcb"
        ]
    );

    let bom_args = args_to_strings(&build_export_bom_args(
        sch,
        Path::new("bom.csv"),
        &BomExportOptions::default(),
    ));
    assert!(bom_args.starts_with(&["sch".to_owned(), "export".to_owned(), "bom".to_owned()]));
    assert!(
        bom_args
            .windows(2)
            .any(|w| w == ["--ref-range-delimiter", ""])
    );

    let sch_pdf_args = args_to_strings(&build_export_sch_pdf_args(sch, Path::new("sch.pdf")));
    assert_eq!(
        sch_pdf_args,
        vec!["sch", "export", "pdf", "-o", "sch.pdf", "board.kicad_sch"]
    );

    let top_pdf_args = args_to_strings(&build_export_pcb_assembly_pdf_args(
        pcb,
        Path::new("top.pdf"),
        AssemblySide::Top,
    ));
    assert!(!top_pdf_args.contains(&"--mirror".to_owned()));
    let bot_pdf_args = args_to_strings(&build_export_pcb_assembly_pdf_args(
        pcb,
        Path::new("bot.pdf"),
        AssemblySide::Bottom,
    ));
    assert!(bot_pdf_args.contains(&"--mirror".to_owned()));

    Ok(())
}

#[test]
fn pcbway_gerber_renamer_flat_zip_crc32_and_byte_identical_fab_notes() -> TestResult {
    let expected_mappings = [
        ("owo-mobo-F_Cu.gbr", "owo-mobo-v3.GTL"),
        ("owo-mobo-In1_Cu.gbr", "owo-mobo-v3.GL2"),
        ("owo-mobo-In2_Cu.gbr", "owo-mobo-v3.GL3"),
        ("owo-mobo-B_Cu.gbr", "owo-mobo-v3.GBL"),
        ("owo-mobo-F_Mask.gbr", "owo-mobo-v3.GTS"),
        ("owo-mobo-B_Mask.gbr", "owo-mobo-v3.GBS"),
        ("owo-mobo-F_Silkscreen.gbr", "owo-mobo-v3.GTO"),
        ("owo-mobo-B_Silkscreen.gbr", "owo-mobo-v3.GBO"),
        ("owo-mobo-F_Paste.gbr", "owo-mobo-v3.GTP"),
        ("owo-mobo-B_Paste.gbr", "owo-mobo-v3.GBP"),
        ("owo-mobo-Edge_Cuts.gbr", "owo-mobo-v3.GKO"),
        ("owo-mobo-PTH.drl", "owo-mobo-v3-PTH.DRL"),
        ("owo-mobo-NPTH.drl", "owo-mobo-v3-NPTH.DRL"),
    ];
    for (raw, expected) in expected_mappings {
        assert_eq!(
            map_gerber_filename_to_pcbway(raw, "owo-mobo-v3").as_deref(),
            Some(expected),
            "unexpected mapping for {raw}"
        );
    }

    // Verify standard IEEE 802.3 CRC-32 check vector (`"123456789"` -> `0xCBF43926`) inside ZIP header.
    let crc_zip = build_deterministic_flat_zip(&[ZipEntry {
        name: "check.txt".to_owned(),
        bytes: b"123456789".to_vec(),
    }])?;
    let crc_parsed = parse_and_verify_stored_zip(&crc_zip)?;
    assert_eq!(
        crc_parsed.get("check.txt").map(|entry| entry.crc32),
        Some(0xCBF4_3926)
    );

    let root = workspace_root()?;
    let staging_root = resolve_staging_root(&root)?;
    let staged = StagedTempDir::create(&staging_root, "test-cam")?;
    let gerber_dir = staged.path().join("gerbers");
    let drill_dir = staged.path().join("drills");
    fs::create_dir(&gerber_dir)?;
    fs::create_dir(&drill_dir)?;

    for raw in [
        "board-F_Cu.gbr",
        "board-In1_Cu.gbr",
        "board-In2_Cu.gbr",
        "board-B_Cu.gbr",
        "board-F_Mask.gbr",
        "board-B_Mask.gbr",
        "board-F_Silkscreen.gbr",
        "board-B_Silkscreen.gbr",
        "board-F_Paste.gbr",
        "board-B_Paste.gbr",
        "board-Edge_Cuts.gbr",
    ] {
        fs::write(gerber_dir.join(raw), format!("G04 {raw}*\nM02*\n"))?;
    }
    fs::write(drill_dir.join("board-PTH.drl"), "M48\nMETRIC\nM30\n")?;
    fs::write(drill_dir.join("board-NPTH.drl"), "M48\nMETRIC\nM30\n")?;

    let normalized = normalize_gerber_and_drill_dir(&gerber_dir, &drill_dir, "owo-mobo-v3")?;

    // Calling with the same directory for both Gerber & drill must NOT fail with duplicate error.
    let combined_dir = staged.path().join("combined-cam");
    fs::create_dir(&combined_dir)?;
    for entry in fs::read_dir(&gerber_dir)?.chain(fs::read_dir(&drill_dir)?) {
        let entry = entry?;
        fs::copy(entry.path(), combined_dir.join(entry.file_name()))?;
    }
    let combined_normalized =
        normalize_gerber_and_drill_dir(&combined_dir, &combined_dir, "owo-mobo-v3")?;
    assert_eq!(combined_normalized, normalized);

    let mut fab_spec = FabNotesSpec::owo_terminal_v3("V3-TEST");
    fab_spec.hold_banner = Some("HOLD — PRELIMINARY PROTOTYPE ONLY (Gate 1 #22)".to_owned());
    let fab_notes = render_fab_notes(&fab_spec);
    assert!(fab_notes.starts_with("HOLD — PRELIMINARY PROTOTYPE ONLY (Gate 1 #22)\n\n"));
    assert!(fab_notes.contains("Matte Black"));
    assert!(fab_notes.contains("ENIG"));
    assert!(fab_notes.contains("2U\""));
    assert!(fab_notes.contains("White"));

    let mut zip_entries: Vec<ZipEntry> = normalized
        .iter()
        .map(|f| ZipEntry {
            name: f.filename.clone(),
            bytes: f.bytes.clone(),
        })
        .collect();
    zip_entries.push(ZipEntry {
        name: "FAB-NOTES.txt".to_owned(),
        bytes: fab_notes.as_bytes().to_vec(),
    });

    let zip_a = build_deterministic_flat_zip(&zip_entries)?;
    let mut reversed = zip_entries.clone();
    reversed.reverse();
    let zip_b = build_deterministic_flat_zip(&reversed)?;
    assert_eq!(
        zip_a, zip_b,
        "ZIP output must be byte-identical regardless of input order"
    );

    let parsed = parse_and_verify_stored_zip(&zip_a)?;
    for name in parsed.keys() {
        assert!(!name.contains('/'), "ZIP entry must be flat: {name}");
        assert!(!name.contains('\\'), "ZIP entry must be flat: {name}");
    }
    assert_eq!(
        parsed
            .get("FAB-NOTES.txt")
            .map(|entry| entry.bytes.as_slice()),
        Some(fab_notes.as_bytes())
    );
    assert!(parsed.contains_key("owo-mobo-v3.GL2"));
    assert!(parsed.contains_key("owo-mobo-v3.GL3"));
    assert!(parsed.contains_key("owo-mobo-v3.GKO"));
    assert!(parsed.contains_key("owo-mobo-v3-PTH.DRL"));

    // Reject nested paths and empty entries in ZIP builder.
    assert!(matches!(
        build_deterministic_flat_zip(&[ZipEntry {
            name: "sub/layer.GTL".to_owned(),
            bytes: b"data".to_vec(),
        }]),
        Err(KicadCompilerError::ZipArchive { .. })
    ));
    assert!(matches!(
        build_deterministic_flat_zip(&[ZipEntry {
            name: "empty.GTL".to_owned(),
            bytes: Vec::new(),
        }]),
        Err(KicadCompilerError::ZipArchive { .. })
    ));

    // Missing required inner copper layer (In1_Cu -> .GL2) must fail closed.
    let incomplete_dir = staged.path().join("gerbers-missing-gl2");
    fs::create_dir(&incomplete_dir)?;
    for raw in [
        "board-F_Cu.gbr",
        "board-In2_Cu.gbr",
        "board-B_Cu.gbr",
        "board-F_Mask.gbr",
        "board-B_Mask.gbr",
        "board-F_Silkscreen.gbr",
        "board-B_Silkscreen.gbr",
        "board-F_Paste.gbr",
        "board-Edge_Cuts.gbr",
    ] {
        fs::write(incomplete_dir.join(raw), format!("G04 {raw}*\nM02*\n"))?;
    }
    assert!(matches!(
        normalize_gerber_and_drill_dir(&incomplete_dir, &drill_dir, "owo-mobo-v3"),
        Err(KicadCompilerError::CamNormalization { .. })
    ));

    Ok(())
}

#[test]
fn cpl_normalizer_retains_hybrid_usb4105_excludes_tht_dnp_and_enforces_parity() -> TestResult {
    let bom_rows = vec![
        BomRow {
            line_number: 1,
            designators: vec!["R1".to_owned()],
            manufacturer: "Yageo".to_owned(),
            mpn: "RC0603FR-0710KL".to_owned(),
            description: "10k 1% 50V 0603 Resistor".to_owned(),
            package: "0603".to_owned(),
            mount_type: BomMountType::Smt,
            supplier: "LCSC / DigiKey".to_owned(),
            supplier_pn: "C25804 / 311-10.0KHRCT-ND".to_owned(),
            dnp: false,
            remarks: String::new(),
        },
        BomRow {
            line_number: 2,
            designators: vec!["J1".to_owned()],
            manufacturer: "GCT".to_owned(),
            mpn: "USB4105-GF-A".to_owned(),
            description: "USB-C 16-Pin Mid-Mount Receptacle".to_owned(),
            package: "USB-C-16P-HYBRID".to_owned(),
            mount_type: BomMountType::Hybrid,
            supplier: "DigiKey / Mouser".to_owned(),
            supplier_pn: "2073-USB4105-GF-ACT-ND / 640-USB4105-GF-A".to_owned(),
            dnp: false,
            remarks: "Paste-in-hole shield tabs".to_owned(),
        },
        BomRow {
            line_number: 3,
            designators: vec!["J2".to_owned()],
            manufacturer: "Mill-Max".to_owned(),
            mpn: "829-22-005-20-001101".to_owned(),
            description: "5-Pin Pogo Header".to_owned(),
            package: "PTH-5P".to_owned(),
            mount_type: BomMountType::Tht,
            supplier: "DigiKey / Mouser".to_owned(),
            supplier_pn: "ED90351-ND / 575-8292200520001101".to_owned(),
            dnp: false,
            remarks: String::new(),
        },
        BomRow {
            line_number: 4,
            designators: vec!["TP1".to_owned()],
            manufacturer: "OwO".to_owned(),
            mpn: "RECOVERY-PAD".to_owned(),
            description: "Bench Recovery Pad".to_owned(),
            package: "TP-1MM".to_owned(),
            mount_type: BomMountType::Dnp,
            supplier: String::new(),
            supplier_pn: String::new(),
            dnp: true,
            remarks: "DNP".to_owned(),
        },
        BomRow {
            line_number: 5,
            designators: vec!["H1".to_owned()],
            manufacturer: "OwO".to_owned(),
            mpn: "M2-HOLE".to_owned(),
            description: "M2 Mounting Hole".to_owned(),
            package: "NPTH-2.2MM".to_owned(),
            mount_type: BomMountType::Mechanical,
            supplier: String::new(),
            supplier_pn: String::new(),
            dnp: false,
            remarks: String::new(),
        },
        BomRow {
            line_number: 6,
            designators: vec!["FID1".to_owned()],
            manufacturer: "OwO".to_owned(),
            mpn: "FIDUCIAL-1MM".to_owned(),
            description: "Optical Fiducial".to_owned(),
            package: "FID-1MM".to_owned(),
            mount_type: BomMountType::Fiducial,
            supplier: String::new(),
            supplier_pn: String::new(),
            dnp: false,
            remarks: String::new(),
        },
    ];

    // Includes `-0.00001` to verify negative-zero rounding canonicalization -> `"0.0000"`.
    let raw_pos_csv = "\
Ref,Val,Package,PosX,PosY,Rot,Side
\"R1\",\"10k\",\"0603\",12.5000,-0.00001,90.0000,top
\"J1\",\"USB4105-GF-A\",\"USB-C-16P-HYBRID\",35.0000mm,2.5000Mm,180.0000deg,bottom
\"J2\",\"829-22-005\",\"PTH-5P\",35.0000,45.0000,0.0000,top
\"TP1\",\"RECOVERY\",\"TP-1MM\",5.0000,5.0000,0.0000,bottom
\"H1\",\"M2\",\"NPTH-2.2MM\",3.0000,3.0000,0.0000,top
\"FID1\",\"FID\",\"FID-1MM\",2.0000,2.0000,0.0000,top
";

    let cpl_rows = normalize_cpl_from_bom(raw_pos_csv, &bom_rows)?;
    let designators: Vec<&str> = cpl_rows.iter().map(|r| r.designator.as_str()).collect();
    assert_eq!(designators, vec!["J1", "R1"]);
    assert_eq!(cpl_rows[0].layer, "Bottom");
    assert_eq!(cpl_rows[1].layer, "Top");
    assert_eq!(cpl_rows[1].mid_y_mm, "0.0000");

    let cpl_csv = format_pcbway_cpl_csv(&cpl_rows);
    assert!(cpl_csv.starts_with("Designator,Mid X,Mid Y,Layer,Rotation\n"));
    assert!(cpl_csv.contains("J1,35.0000,2.5000,Bottom,180.0000\n"));
    assert!(cpl_csv.contains("R1,12.5000,0.0000,Top,90.0000\n"));
    assert!(!cpl_csv.contains("J2,"));
    assert!(!cpl_csv.contains("TP1,"));
    assert!(!cpl_csv.contains("H1,"));
    assert!(!cpl_csv.contains("FID1,"));

    let bom_csv = format_pcbway_bom_csv(&bom_rows)?;
    assert!(
        bom_csv.starts_with(
            "Line #,Designator,Qty,Manufacturer,MPN,Description,Package,Type,Supplier,Supplier PN,Remarks\n"
        )
    );
    assert!(bom_csv.contains("LCSC / DigiKey,C25804 / 311-10.0KHRCT-ND,"));

    // Simulate `--smd-only` bug dropping Hybrid USB4105-GF-A -> MUST fail closed with CplParityMismatch.
    let dropped_hybrid_pos = "\
Ref,Val,Package,PosX,PosY,Rot,Side
\"R1\",\"10k\",\"0603\",12.5000,8.2500,90.0000,top
";
    match normalize_cpl_from_bom(dropped_hybrid_pos, &bom_rows) {
        Err(KicadCompilerError::CplParityMismatch { missing_in_cpl, .. }) => {
            assert_eq!(missing_in_cpl, vec!["J1".to_owned()]);
        }
        other => return Err(format!("expected CplParityMismatch, got {other:?}").into()),
    }

    // Extra untracked designator in pos CSV -> MUST fail closed.
    let extra_pos = "\
Ref,Val,Package,PosX,PosY,Rot,Side
\"R1\",\"10k\",\"0603\",12.5000,8.2500,90.0000,top
\"J1\",\"USB4105-GF-A\",\"USB-C\",35.0000,2.5000,180.0000,bottom
\"U99\",\"GHOST\",\"QFN\",10.0000,10.0000,0.0000,top
";
    match normalize_cpl_from_bom(extra_pos, &bom_rows) {
        Err(KicadCompilerError::CplParityMismatch { extra_in_cpl, .. }) => {
            assert_eq!(extra_in_cpl, vec!["U99".to_owned()]);
        }
        other => return Err(format!("expected CplParityMismatch for extra, got {other:?}").into()),
    }

    // Duplicate designator in pos CSV -> MUST fail closed.
    let duplicate_pos = "\
Ref,Val,Package,PosX,PosY,Rot,Side
\"R1\",\"10k\",\"0603\",12.5000,8.2500,90.0000,top
\"R1\",\"10k\",\"0603\",12.5000,8.2500,90.0000,top
\"J1\",\"USB4105-GF-A\",\"USB-C\",35.0000,2.5000,180.0000,bottom
";
    match normalize_cpl_from_bom(duplicate_pos, &bom_rows) {
        Err(KicadCompilerError::CplParityMismatch {
            duplicate_in_cpl, ..
        }) => {
            assert_eq!(duplicate_in_cpl, vec!["R1".to_owned()]);
        }
        other => {
            return Err(format!("expected CplParityMismatch for duplicate, got {other:?}").into());
        }
    }

    // Reject conflicting/duplicate BOM designators and empty required BOM columns.
    let mut conflicting_bom = bom_rows.clone();
    conflicting_bom.push(BomRow {
        line_number: 7,
        designators: vec!["R1".to_owned()],
        manufacturer: "Yageo".to_owned(),
        mpn: "RC0603FR-0710KL".to_owned(),
        description: "Duplicate R1".to_owned(),
        package: "0603".to_owned(),
        mount_type: BomMountType::Dnp,
        supplier: String::new(),
        supplier_pn: String::new(),
        dnp: true,
        remarks: "DNP".to_owned(),
    });
    assert!(matches!(
        normalize_cpl_from_bom(raw_pos_csv, &conflicting_bom),
        Err(KicadCompilerError::CamNormalization { .. })
    ));

    let mut blank_mfr_bom = bom_rows.clone();
    blank_mfr_bom[0].manufacturer = "   ".to_owned();
    assert!(matches!(
        format_pcbway_bom_csv(&blank_mfr_bom),
        Err(KicadCompilerError::CamNormalization { .. })
    ));

    let mut blank_supplier_bom = bom_rows.clone();
    blank_supplier_bom[0].supplier = "   ".to_owned();
    assert!(matches!(
        format_pcbway_bom_csv(&blank_supplier_bom),
        Err(KicadCompilerError::CamNormalization { .. })
    ));

    let mut blank_supplier_pn_bom = bom_rows.clone();
    blank_supplier_pn_bom[0].supplier_pn = "   ".to_owned();
    assert!(matches!(
        format_pcbway_bom_csv(&blank_supplier_pn_bom),
        Err(KicadCompilerError::CamNormalization { .. })
    ));

    // Reject trailing garbage after closing quote, mismatched unit suffixes, and empty Ref cells.
    let bad_quote_pos = "Ref,Val,Package,PosX,PosY,Rot,Side\n\"R1\"junk,10k,0603,1,2,0,top\n";
    assert!(matches!(
        normalize_cpl_from_bom(bad_quote_pos, &bom_rows),
        Err(KicadCompilerError::CsvParse { .. })
    ));
    let wrong_unit_pos = "\
Ref,Val,Package,PosX,PosY,Rot,Side
\"R1\",\"10k\",\"0603\",12.5deg,8.25,90,top
\"J1\",\"USB4105-GF-A\",\"USB-C\",35.0,2.5,180,bottom
";
    assert!(matches!(
        normalize_cpl_from_bom(wrong_unit_pos, &bom_rows),
        Err(KicadCompilerError::CsvParse { .. })
    ));
    let empty_ref_pos = "\
Ref,Val,Package,PosX,PosY,Rot,Side
\"\",\"10k\",\"0603\",12.5,8.25,90,top
";
    assert!(matches!(
        normalize_cpl_from_bom(empty_ref_pos, &bom_rows),
        Err(KicadCompilerError::CsvParse { .. })
    ));

    Ok(())
}

#[test]
fn mock_runner_handles_noisy_stderr_exit5_multisheet_stale_witness_mutex_and_timeout() -> TestResult
{
    let root = workspace_root()?;
    let staging_root = resolve_staging_root(&root)?;
    let staged = StagedTempDir::create(&staging_root, "test-mock-kicad")?;

    let pcb_path =
        atomic_write_private(staged.path(), "board.kicad_pcb", b"(kicad_pcb original)\n")?;
    let sch_path = atomic_write_private(staged.path(), "board.kicad_sch", b"(kicad_sch root)\n")?;
    // Hierarchical child sheet that MUST be staged for read-only `--schematic-parity` DRC.
    let _child_sheet = atomic_write_private(
        staged.path(),
        "board-Sheet2-MCU.kicad_sch",
        b"(kicad_sch child)\n",
    )?;
    let active_lock_dir = staged.path().join("concurrency-probe");
    let overlap_marker = staged.path().join("overlap-detected");
    let multisheet_seen_marker = staged.path().join("multisheet-staged-ok");

    let mock_script = format!(
        r#"#!/bin/sh
set -eu
echo "WARN: KiCad preferences lock busy — NOT VALID JSON {{{{" >&2
echo "stdout chatter that must never be parsed as JSON"
LOCKDIR="{lock_dir}"
OVERLAP="{overlap}"
MULTISHEET_OK="{multisheet_ok}"
if ! mkdir "$LOCKDIR" 2>/dev/null; then
  echo "overlap" > "$OVERLAP"
fi
trap 'rmdir "$LOCKDIR" 2>/dev/null || true' EXIT

OUT=""
SAVE_BOARD=0
PREV=""
LAST=""
for arg in "$@"; do
  if [ "$PREV" = "-o" ]; then
    OUT="$arg"
  fi
  if [ "$arg" = "--save-board" ]; then
    SAVE_BOARD=1
  fi
  PREV="$arg"
  LAST="$arg"
done

sleep 0.08
if [ "$1" = "sch" ] && [ "$2" = "erc" ]; then
  cat > "$OUT" <<'JSON'
{{"source":"board.kicad_sch","kicad_version":"10.0.8","coordinate_units":"mm","sheets":[{{"path":"/","uuid_path":"/0","violations":[{{"type":"pin_not_driven","description":"Mock ERC warning","severity":"warning","excluded":false}}]}}]}}
JSON
  exit 5
elif [ "$1" = "pcb" ] && [ "$2" = "drc" ]; then
  BOARD_DIR="$(dirname "$LAST")"
  if [ "$SAVE_BOARD" = "0" ] && [ -f "$BOARD_DIR/board-Sheet2-MCU.kicad_sch" ]; then
    echo "ok" > "$MULTISHEET_OK"
  fi
  if [ "$SAVE_BOARD" = "1" ]; then
    printf '(kicad_pcb refilled)\n' > "$LAST"
  else
    printf '(kicad_pcb mutated-copy)\n' > "$LAST"
  fi
  cat > "$OUT" <<'JSON'
{{"source":"board.kicad_pcb","kicad_version":"10.0.8","coordinate_units":"mm","violations":[],"unconnected_items":[],"schematic_parity":[]}}
JSON
  exit 0
elif [ "$1" = "pcb" ] && [ "$2" = "export" ] && [ "$3" = "step" ]; then
  printf 'ISO-10303-21;\nEND-ISO-10303-21;\n' > "$OUT"
  exit 0
elif [ "$1" = "pcb" ] && [ "$2" = "export" ] && [ "$3" = "glb" ]; then
  : > "$OUT"
  exit 0
fi
exit 1
"#,
        lock_dir = active_lock_dir.display(),
        overlap = overlap_marker.display(),
        multisheet_ok = multisheet_seen_marker.display(),
    );
    let mock_bin = write_mock_script(staged.path(), "mock-kicad-cli", &mock_script)?;

    let runner =
        KicadRunner::with_unchecked_binary(&mock_bin, KicadRunnerConfig::for_workspace(&root))?;

    // Noisy stderr + exit code 5 ERC parses cleanly from `-o <file>`.
    let erc = runner.run_sch_erc(&sch_path)?;
    assert_eq!(erc.kicad_version, "10.0.8");
    assert_eq!(erc.error_count(), 0);
    assert_eq!(erc.warning_count(), 1);

    // `save_board = false` runs on an isolated staged copy WITH child `*.kicad_sch` sheets and
    // leaves the workspace PCB completely untouched.
    let drc_readonly = runner.run_pcb_drc(&pcb_path, false)?;
    assert!(drc_readonly.report.is_clean());
    assert!(drc_readonly.refilled_board.is_none());
    assert_eq!(fs::read(&pcb_path)?, b"(kicad_pcb original)\n");
    assert!(
        multisheet_seen_marker.is_file(),
        "read-only DRC staging must copy sibling hierarchical *.kicad_sch sub-sheets"
    );

    // `refill_board_for_export` refills & saves the board and produces a clean `RefilledBoard` witness.
    let witness = runner.refill_board_for_export(&pcb_path)?;
    witness.require_clean_drc()?;
    assert_eq!(fs::read(&pcb_path)?, b"(kicad_pcb refilled)\n");

    let step_out = staged.path().join("board.step");
    let exported_step = runner.export_step(&witness, &step_out)?;
    assert!(exported_step.is_file());

    // Zero-byte output from mock `export glb` must fail closed with `MissingOutputArtifact`.
    let empty_glb_out = staged.path().join("board.glb");
    assert!(matches!(
        runner.export_glb(&witness, &empty_glb_out),
        Err(KicadCompilerError::MissingOutputArtifact { .. })
    ));
    assert!(!empty_glb_out.exists());

    // Forbidden `/private/tmp` destination must fail closed BEFORE creating any directory on disk.
    let forbidden_dir = PathBuf::from("/private/tmp/owo-kicad-compiler-must-never-exist");
    assert!(matches!(
        runner.export_step(&witness, &forbidden_dir.join("out.step")),
        Err(KicadCompilerError::CadFs(
            CadFsError::ForbiddenTempRoot { .. }
        ))
    ));
    assert!(!forbidden_dir.exists());

    // Unsupported render image extension fails closed with `InvalidInput`.
    assert!(matches!(
        runner.render_board(
            &witness,
            &staged.path().join("board.webp"),
            &RenderBoardOptions::default(),
        ),
        Err(KicadCompilerError::InvalidInput { .. })
    ));

    // Mutating the PCB on disk invalidates the `RefilledBoard` SHA-256 witness -> fails closed!
    atomic_write_private(staged.path(), "board.kicad_pcb", b"(kicad_pcb tampered)\n")?;
    assert!(matches!(
        runner.export_step(&witness, &staged.path().join("stale.step")),
        Err(KicadCompilerError::StaleBoardWitness { .. })
    ));

    // Process-wide mutex serialization across 4 concurrent threads: zero overlap!
    let barrier = Arc::new(Barrier::new(4));
    let mut handles = Vec::new();
    for _ in 0..4 {
        let runner_clone = runner.clone();
        let sch_clone = sch_path.clone();
        let barrier_clone = Arc::clone(&barrier);
        handles.push(thread::spawn(move || -> Result<(), String> {
            barrier_clone.wait();
            let report = runner_clone
                .run_sch_erc(&sch_clone)
                .map_err(|e| e.to_string())?;
            if report.kicad_version != "10.0.8" {
                return Err(format!("unexpected version: {}", report.kicad_version));
            }
            Ok(())
        }));
    }
    for handle in handles {
        match handle.join() {
            Ok(Ok(())) => {}
            Ok(Err(msg)) => return Err(msg.into()),
            Err(_) => return Err("worker thread panicked".into()),
        }
    }
    assert!(
        !overlap_marker.exists(),
        "process-wide mutex failed to serialize concurrent kicad-cli invocations"
    );

    // Timeout enforcement kills hung mock process group cleanly.
    let slow_script = "#!/bin/sh\nsleep 5\n";
    let slow_bin = write_mock_script(staged.path(), "slow-kicad-cli", slow_script)?;
    let mut fast_timeout_cfg = KicadRunnerConfig::for_workspace(&root);
    fast_timeout_cfg.timeout = Duration::from_millis(150);
    fast_timeout_cfg.kill_grace_period = Duration::from_millis(50);
    let slow_runner = KicadRunner::with_unchecked_binary(&slow_bin, fast_timeout_cfg)?;
    let timed_out = slow_runner.run_sch_erc(&sch_path);
    assert!(matches!(
        timed_out,
        Err(KicadCompilerError::CadFs(
            CadFsError::ProcessTimedOut { .. }
        ))
    ));

    Ok(())
}

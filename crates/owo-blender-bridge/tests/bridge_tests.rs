//! Unit, subprocess-isolation, and live Blender 5.2 LTS integration tests for `owo-blender-bridge`.

use std::ffi::OsString;
use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use owo_blender_bridge::{
    BlenderBridge, BlenderBridgeConfig, BlenderBridgeError, BlenderJobSpec, CadInputSpec,
    CollisionMatrixSpec, DEFAULT_MACOS_BLENDER_BIN, DatumCheckSpec, ENV_OWO_BLENDER_BIN,
    GlbExportSpec, JOB_SCHEMA_VERSION, MeshAuditSpec, RenderEngine, RenderSpec, StlExportSpec,
    UsbcPortSweepSpec, build_blender_cli_args, parse_blender_version, resolve_blender_binary,
    resolve_blender_binary_with_seams, verify_blender_version,
};
use owo_cad_fs::{CadFsError, StagedTempDir, resolve_staging_root};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Resolves the workspace root from `CARGO_MANIFEST_DIR` (`crates/owo-blender-bridge`).
fn repo_root() -> Result<PathBuf, Box<dyn std::error::Error>> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let root = manifest_dir
        .ancestors()
        .nth(2)
        .ok_or("unable to derive workspace root from CARGO_MANIFEST_DIR")?;
    Ok(root.to_path_buf())
}

/// Creates a private `0o700` test staging directory rooted outside `/tmp`.
fn make_test_dir(prefix: &str) -> Result<StagedTempDir, Box<dyn std::error::Error>> {
    let root = resolve_staging_root(&repo_root()?)?;
    Ok(StagedTempDir::create(&root, prefix)?)
}

/// Writes an executable shell script inside `dir` with mode `0o700`.
fn write_executable_script(
    dir: &Path,
    filename: &str,
    body: &str,
) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let path = dir.join(filename);
    fs::write(&path, body)?;
    fs::set_permissions(&path, Permissions::from_mode(0o700))?;
    Ok(path)
}

/// Writes a watertight right-handed box `.obj` fixture in millimeters.
fn write_box_obj_mm(
    path: &Path,
    min: [f64; 3],
    max: [f64; 3],
) -> Result<(), Box<dyn std::error::Error>> {
    let content = format!(
        "# Synthetic box fixture (mm)\n\
         v {x0} {y0} {z0}\n\
         v {x1} {y0} {z0}\n\
         v {x1} {y1} {z0}\n\
         v {x0} {y1} {z0}\n\
         v {x0} {y0} {z1}\n\
         v {x1} {y0} {z1}\n\
         v {x1} {y1} {z1}\n\
         v {x0} {y1} {z1}\n\
         f 1 4 3 2\n\
         f 5 6 7 8\n\
         f 1 2 6 5\n\
         f 2 3 7 6\n\
         f 3 4 8 7\n\
         f 4 1 5 8\n",
        x0 = min[0],
        y0 = min[1],
        z0 = min[2],
        x1 = max[0],
        y1 = max[1],
        z1 = max[2],
    );
    fs::write(path, content)?;
    Ok(())
}

/// Constructs a minimal valid `BlenderJobSpec` pointing at `input_path`.
fn minimal_job_spec(input_path: PathBuf) -> BlenderJobSpec {
    BlenderJobSpec {
        inputs: vec![CadInputSpec {
            name: "Test_Block".to_owned(),
            path: input_path,
            role: Some("enclosure".to_owned()),
            unit_scale: None,
            location_mm: None,
            rotation_deg: None,
            forward_axis: None,
            up_axis: None,
            step_converter_cmd: None,
            preserve_materials: Some(true),
            fallback_color_rgb: None,
        }],
        datum_checks: Vec::new(),
        collision_matrix: None,
        usbc_port_sweeps: Vec::new(),
        mesh_audits: None,
        renders: Vec::new(),
        glb_export: None,
        stl_exports: Vec::new(),
    }
}

#[test]
fn resolve_blender_binary_honors_strict_precedence_and_fails_closed() -> TestResult {
    let custom = PathBuf::from("/opt/custom/blender");
    let resolved = resolve_blender_binary_with_seams(
        |key| match key {
            ENV_OWO_BLENDER_BIN => Some(OsString::from(&custom)),
            _ => None,
        },
        |path| path == custom,
    )?;
    assert_eq!(resolved, custom);

    // Invalid explicit OWO_BLENDER_BIN must fail closed instead of falling back to macOS default.
    let err = resolve_blender_binary_with_seams(
        |key| match key {
            ENV_OWO_BLENDER_BIN => Some(OsString::from("/nonexistent/blender")),
            _ => None,
        },
        |path| path == Path::new(DEFAULT_MACOS_BLENDER_BIN),
    );
    assert!(matches!(
        err,
        Err(BlenderBridgeError::BlenderNotFound { .. })
    ));

    // Falls back to macOS bundle when OWO_BLENDER_BIN is unset.
    let resolved_default = resolve_blender_binary_with_seams(
        |_| None,
        |path| path == Path::new(DEFAULT_MACOS_BLENDER_BIN),
    )?;
    assert_eq!(resolved_default, PathBuf::from(DEFAULT_MACOS_BLENDER_BIN));

    // Falls back to `blender` on PATH when macOS bundle is absent.
    let path_bin = PathBuf::from("/opt/homebrew/bin/blender");
    let resolved_path = resolve_blender_binary_with_seams(
        |key| match key {
            "PATH" => Some(OsString::from("/usr/local/bin:/opt/homebrew/bin")),
            _ => None,
        },
        |path| path == path_bin,
    )?;
    assert_eq!(resolved_path, path_bin);
    Ok(())
}

#[test]
fn parse_blender_version_enforces_5_2_minimum_on_both_sides() -> TestResult {
    let v521 = parse_blender_version("Blender 5.2.1 LTS\n\tbuild date: 2026-08-25\n")?;
    assert_eq!((v521.major, v521.minor, v521.patch), (5, 2, 1));
    assert!(v521.is_supported());

    let v520 = parse_blender_version("Blender 5.2.0")?;
    assert_eq!((v520.major, v520.minor, v520.patch), (5, 2, 0));

    let v600 = parse_blender_version("Blender 6.0")?;
    assert_eq!((v600.major, v600.minor, v600.patch), (6, 0, 0));

    for bad in [
        "Blender 5.1.9",
        "Blender 4.5.2 LTS",
        "Blender 5.2.1.4",
        "not blender output",
        "",
    ] {
        let res = parse_blender_version(bad);
        assert!(
            matches!(
                res,
                Err(BlenderBridgeError::UnsupportedBlenderVersion {
                    minimum_major: 5,
                    minimum_minor: 2,
                    ..
                })
            ),
            "expected UnsupportedBlenderVersion for `{bad}`, got {res:?}"
        );
    }
    Ok(())
}

#[test]
fn build_blender_cli_args_matches_exact_hardened_flag_vector() {
    let runner = Path::new("hardware/blender/common/headless_runner.py");
    let manifest = Path::new("staged/job.json");
    let args = build_blender_cli_args(runner, manifest);
    let expected: Vec<OsString> = [
        "--background",
        "--factory-startup",
        "--offline-mode",
        "--disable-autoexec",
        "-noaudio",
        "--python-exit-code",
        "1",
        "--disable-depsgraph-on-file-load",
        "--python",
        "hardware/blender/common/headless_runner.py",
        "--",
        "staged/job.json",
    ]
    .into_iter()
    .map(OsString::from)
    .collect();
    assert_eq!(args, expected);
}

#[test]
fn job_validation_rejects_invalid_specs_before_staging() -> TestResult {
    let mut empty = minimal_job_spec(PathBuf::from("a.obj"));
    empty.inputs.clear();
    assert!(matches!(
        empty.validate(),
        Err(BlenderBridgeError::InvalidJobSpec { .. })
    ));

    let mut bad_render = minimal_job_spec(PathBuf::from("a.obj"));
    bad_render.renders.push(RenderSpec {
        name: "Zero_Width".to_owned(),
        output_path: PathBuf::from("out.png"),
        camera_location_mm: [10.0, -10.0, 10.0],
        camera_target_mm: [0.0, 0.0, 0.0],
        lens_mm: None,
        width: 0,
        height: 100,
        samples: 8,
        engine: RenderEngine::Cycles,
        use_denoising: true,
        exposure: None,
    });
    assert!(matches!(
        bad_render.validate(),
        Err(BlenderBridgeError::InvalidJobSpec { .. })
    ));

    let mut zero_axis = minimal_job_spec(PathBuf::from("a.obj"));
    zero_axis.usbc_port_sweeps.push(UsbcPortSweepSpec {
        name: "Bad_Axis".to_owned(),
        origin_mm: [0.0, 0.0, 0.0],
        axis: [0.0, 0.0, 0.0],
        up_axis: None,
        width_mm: None,
        height_mm: None,
        length_mm: None,
        ignore_parts: Vec::new(),
    });
    assert!(matches!(
        zero_axis.validate(),
        Err(BlenderBridgeError::InvalidJobSpec { .. })
    ));

    let mut zero_up = minimal_job_spec(PathBuf::from("a.obj"));
    zero_up.usbc_port_sweeps.push(UsbcPortSweepSpec {
        name: "Bad_Up".to_owned(),
        origin_mm: [0.0, 0.0, 0.0],
        axis: [0.0, 1.0, 0.0],
        up_axis: Some([0.0, 0.0, 0.0]),
        width_mm: None,
        height_mm: None,
        length_mm: None,
        ignore_parts: Vec::new(),
    });
    assert!(matches!(
        zero_up.validate(),
        Err(BlenderBridgeError::InvalidJobSpec { .. })
    ));

    let mut nan_loc = minimal_job_spec(PathBuf::from("a.obj"));
    nan_loc.inputs[0].location_mm = Some([f64::NAN, 0.0, 0.0]);
    assert!(matches!(
        nan_loc.validate(),
        Err(BlenderBridgeError::InvalidJobSpec { .. })
    ));

    let forbidden_tmp = minimal_job_spec(PathBuf::from("/tmp/forbidden.obj"));
    assert!(matches!(
        forbidden_tmp.validate(),
        Err(BlenderBridgeError::InvalidJobSpec { .. })
    ));

    let traversal_path = minimal_job_spec(PathBuf::from("../escape.obj"));
    assert!(matches!(
        traversal_path.validate(),
        Err(BlenderBridgeError::InvalidJobSpec { .. })
    ));
    Ok(())
}

#[test]
fn mock_runner_verifies_0700_dir_0600_manifest_cli_flags_and_env_clear() -> TestResult {
    let scratch = make_test_dir("mock-blender-ok")?;
    let dummy_runner = scratch.path().join("fake_runner.py");
    fs::write(&dummy_runner, "# dummy runner\n")?;
    let dummy_obj = scratch.path().join("part.obj");
    write_box_obj_mm(&dummy_obj, [0.0, 0.0, 0.0], [10.0, 10.0, 10.0])?;

    let fake_blender = write_executable_script(
        scratch.path(),
        "fake-blender.sh",
        r#"#!/usr/bin/env python3
import json, os, stat, sys
from pathlib import Path

args = sys.argv[1:]
expected_prefix = [
    "--background",
    "--factory-startup",
    "--offline-mode",
    "--disable-autoexec",
    "-noaudio",
    "--python-exit-code",
    "1",
    "--disable-depsgraph-on-file-load",
    "--python",
]
if args[:len(expected_prefix)] != expected_prefix or args[10] != "--":
    print(f"unexpected args: {args}", file=sys.stderr)
    sys.exit(2)

job_path = Path(args[11])
dir_mode = stat.S_IMODE(job_path.parent.stat().st_mode)
file_mode = stat.S_IMODE(job_path.stat().st_mode)
if dir_mode != 0o700:
    print(f"expected staged dir mode 0700, got {oct(dir_mode)}", file=sys.stderr)
    sys.exit(3)
if file_mode != 0o600:
    print(f"expected staged manifest mode 0600, got {oct(file_mode)}", file=sys.stderr)
    sys.exit(4)

if "CARGO_MANIFEST_DIR" in os.environ or "CARGO_PKG_NAME" in os.environ:
    print("ambient parent cargo env leaked into child process", file=sys.stderr)
    sys.exit(5)
if os.environ.get("HOME") != str(job_path.parent) or os.environ.get("TMPDIR") != str(job_path.parent):
    print("HOME/TMPDIR not confined to 0700 staging directory", file=sys.stderr)
    sys.exit(6)

manifest = json.loads(job_path.read_text(encoding="utf-8"))
report_path = Path(manifest["report_path"])
report = {
    "schema_version": "1.0.0",
    "blender_version": [5, 2, 1],
    "blender_version_string": "5.2.1 LTS",
    "passed": True,
    "imported_parts": [],
    "datum_checks": [],
    "collision_matrix": None,
    "usbc_sweeps": [],
    "mesh_audits": [],
    "renders": [],
    "glb_export": None,
    "stl_exports": [],
}
fd = os.open(str(report_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
os.fchmod(fd, 0o600)
os.write(fd, (json.dumps(report) + "\n").encode("utf-8"))
os.close(fd)
"#,
    )?;

    let mut cfg = BlenderBridgeConfig::for_workspace(repo_root()?);
    cfg.runner_script = dummy_runner;
    cfg.timeout = Duration::from_secs(60);

    let bridge = BlenderBridge::with_unchecked_binary(fake_blender, cfg)?;
    let report = bridge.run_job(&minimal_job_spec(dummy_obj))?;
    assert_eq!(report.schema_version, JOB_SCHEMA_VERSION);
    assert_eq!(report.blender_version, vec![5, 2, 1]);
    assert!(report.passed);
    Ok(())
}

#[test]
fn mock_runner_enforces_process_group_timeout_kill_and_nonzero_error() -> TestResult {
    let scratch = make_test_dir("mock-blender-err")?;
    let dummy_runner = scratch.path().join("fake_runner.py");
    fs::write(&dummy_runner, "# dummy runner\n")?;
    let dummy_obj = scratch.path().join("part.obj");
    write_box_obj_mm(&dummy_obj, [0.0, 0.0, 0.0], [10.0, 10.0, 10.0])?;

    // 1. Timeout kill test
    let hung_blender =
        write_executable_script(scratch.path(), "hung-blender.sh", "#!/bin/sh\nsleep 30\n")?;
    let mut timeout_cfg = BlenderBridgeConfig::for_workspace(repo_root()?);
    timeout_cfg.runner_script = dummy_runner.clone();
    timeout_cfg.timeout = Duration::from_millis(200);
    timeout_cfg.kill_grace_period = Duration::from_millis(100);
    let timeout_bridge = BlenderBridge::with_unchecked_binary(hung_blender, timeout_cfg)?;
    let timeout_err = timeout_bridge.run_job(&minimal_job_spec(dummy_obj.clone()));
    assert!(
        matches!(
            timeout_err,
            Err(BlenderBridgeError::Staging(
                CadFsError::ProcessTimedOut { .. }
            ))
        ),
        "expected ProcessTimedOut, got {timeout_err:?}"
    );

    // 2. Non-zero exit test
    let fail_blender = write_executable_script(
        scratch.path(),
        "fail-blender.sh",
        "#!/bin/sh\necho 'synthetic failure' >&2\nexit 7\n",
    )?;
    let mut fail_cfg = BlenderBridgeConfig::for_workspace(repo_root()?);
    fail_cfg.runner_script = dummy_runner.clone();
    fail_cfg.timeout = Duration::from_secs(60);
    let fail_bridge = BlenderBridge::with_unchecked_binary(fail_blender, fail_cfg)?;
    let fail_err = fail_bridge.run_job(&minimal_job_spec(dummy_obj.clone()));
    assert!(
        matches!(
            fail_err,
            Err(BlenderBridgeError::ExecutionFailed {
                exit_code: Some(7),
                ..
            })
        ),
        "expected ExecutionFailed(7), got {fail_err:?}"
    );

    // 3. Missing report when child exits 0 without writing report.json
    let noop_blender =
        write_executable_script(scratch.path(), "noop-blender.sh", "#!/bin/sh\nexit 0\n")?;
    let mut noop_cfg = BlenderBridgeConfig::for_workspace(repo_root()?);
    noop_cfg.runner_script = dummy_runner.clone();
    noop_cfg.timeout = Duration::from_secs(60);
    let noop_bridge = BlenderBridge::with_unchecked_binary(noop_blender, noop_cfg)?;
    let missing_report = noop_bridge.run_job(&minimal_job_spec(dummy_obj.clone()));
    assert!(
        matches!(
            missing_report,
            Err(BlenderBridgeError::MissingReport { .. })
        ),
        "expected MissingReport, got {missing_report:?}"
    );

    // 4. Malformed report.json triggers Serialization error
    let corrupt_blender = write_executable_script(
        scratch.path(),
        "corrupt-blender.sh",
        r#"#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
manifest = json.loads(Path(sys.argv[12]).read_text(encoding="utf-8"))
fd = os.open(manifest["report_path"], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
os.fchmod(fd, 0o600)
os.write(fd, b"{not valid json")
os.close(fd)
"#,
    )?;
    let mut corrupt_cfg = BlenderBridgeConfig::for_workspace(repo_root()?);
    corrupt_cfg.runner_script = dummy_runner;
    corrupt_cfg.timeout = Duration::from_secs(60);
    let corrupt_bridge = BlenderBridge::with_unchecked_binary(corrupt_blender, corrupt_cfg)?;
    let parse_err = corrupt_bridge.run_job(&minimal_job_spec(dummy_obj));
    assert!(
        matches!(
            parse_err,
            Err(BlenderBridgeError::Serialization {
                context: "report deserialization",
                ..
            })
        ),
        "expected Serialization error, got {parse_err:?}"
    );

    // 5. Missing runner script & verify_blender_version against mock binaries
    let mut missing_runner_cfg = BlenderBridgeConfig::for_workspace(repo_root()?);
    missing_runner_cfg.runner_script = scratch.path().join("does_not_exist.py");
    assert!(matches!(
        BlenderBridge::with_unchecked_binary("/bin/sh", missing_runner_cfg),
        Err(BlenderBridgeError::MissingRunnerScript { .. })
    ));

    let v52_bin = write_executable_script(
        scratch.path(),
        "ver-52.sh",
        "#!/bin/sh\necho 'Blender 5.2.1 LTS'\n",
    )?;
    let verified = verify_blender_version(&v52_bin)?;
    assert_eq!((verified.major, verified.minor, verified.patch), (5, 2, 1));

    let v51_bin = write_executable_script(
        scratch.path(),
        "ver-51.sh",
        "#!/bin/sh\necho 'Blender 5.1.0'\n",
    )?;
    assert!(matches!(
        verify_blender_version(&v51_bin),
        Err(BlenderBridgeError::UnsupportedBlenderVersion { .. })
    ));
    Ok(())
}

#[test]
fn live_blender_5_2_batched_bvh_manifold_cycles_metal_oidn_and_exports() -> TestResult {
    // GitHub Actions `macos-15` runners do not preinstall Blender; skip live execution only when absent.
    if let Err(BlenderBridgeError::BlenderNotFound { .. }) = resolve_blender_binary() {
        return Ok(());
    }

    let root = repo_root()?;
    let cfg = BlenderBridgeConfig::for_workspace(&root);
    if !cfg.runner_script.is_file() {
        // Generic owo-maker workspace may not include a local headless_runner.py fixture.
        return Ok(());
    }
    let bridge = BlenderBridge::discover(cfg)?;
    let version = bridge
        .version()
        .ok_or("discover() must populate verified BlenderVersion")?;
    assert!(version.is_supported());

    let scratch = make_test_dir("live-blender-qc")?;
    let shell_obj = scratch.path().join("Shell_Cube.obj");
    let mate_obj = scratch.path().join("Mate_Block.obj");
    write_box_obj_mm(&shell_obj, [-10.0, 0.0, 0.0], [10.0, 20.0, 20.0])?;
    write_box_obj_mm(&mate_obj, [-10.0, 26.0, 0.0], [10.0, 36.0, 20.0])?;

    let render_png = scratch.path().join("cycles_metal_qc.png");
    let glb_out = scratch.path().join("assembly.glb");
    let manifest_out = scratch.path().join("components_manifest.json");
    let stl_out = scratch.path().join("shell_mm.stl");

    let spec = BlenderJobSpec {
        inputs: vec![
            CadInputSpec {
                name: "Shell_Cube".to_owned(),
                path: shell_obj,
                role: Some("enclosure".to_owned()),
                unit_scale: None,
                location_mm: None,
                rotation_deg: None,
                forward_axis: None,
                up_axis: None,
                step_converter_cmd: None,
                preserve_materials: Some(true),
                fallback_color_rgb: Some([0.08, 0.09, 0.11]),
            },
            CadInputSpec {
                name: "Mate_Block".to_owned(),
                path: mate_obj,
                role: Some("diffuser".to_owned()),
                unit_scale: None,
                location_mm: None,
                rotation_deg: None,
                forward_axis: None,
                up_axis: None,
                step_converter_cmd: None,
                preserve_materials: Some(true),
                fallback_color_rgb: Some([0.76, 0.52, 0.19]),
            },
        ],
        datum_checks: vec![DatumCheckSpec {
            name: "Shell_Cube".to_owned(),
            expected_min_mm: Some([-10.0, 0.0, 0.0]),
            expected_max_mm: Some([10.0, 20.0, 20.0]),
            expected_size_mm: Some([20.0, 20.0, 20.0]),
            expected_center_mm: None,
            tolerance_mm: 0.05,
        }],
        collision_matrix: Some(CollisionMatrixSpec {
            enabled: true,
            intentional_touch_allowlist: Vec::new(),
        }),
        usbc_port_sweeps: vec![UsbcPortSweepSpec {
            name: "Rear_USBC_Clear".to_owned(),
            origin_mm: [0.0, 20.5, 10.0],
            axis: [0.0, 1.0, 0.0],
            up_axis: None,
            width_mm: Some(12.5),
            height_mm: Some(7.0),
            length_mm: Some(4.0),
            ignore_parts: Vec::new(),
        }],
        mesh_audits: Some(MeshAuditSpec {
            enabled: true,
            parts: Some(vec!["Shell_Cube".to_owned()]),
            fdm_min_wall_mm: Some(0.80),
            cnc_min_wall_mm: Some(1.35),
            overhang_angle_deg: Some(45.0),
            require_watertight: Some(true),
        }),
        renders: vec![RenderSpec {
            name: "Cycles_Metal_OIDN_QC".to_owned(),
            output_path: render_png.clone(),
            camera_location_mm: [-65.0, -55.0, 50.0],
            camera_target_mm: [0.0, 15.0, 10.0],
            lens_mm: Some(50.0),
            width: 160,
            height: 120,
            samples: 4,
            engine: RenderEngine::Cycles,
            use_denoising: true,
            exposure: Some(0.0),
        }],
        glb_export: Some(GlbExportSpec {
            output_path: glb_out.clone(),
            manifest_path: Some(manifest_out.clone()),
            parts: None,
            assembly_name: Some("Live Rust Bridge QC".to_owned()),
        }),
        stl_exports: vec![StlExportSpec {
            name: "Shell_MM".to_owned(),
            output_path: stl_out.clone(),
            parts: Some(vec!["Shell_Cube".to_owned()]),
            global_scale: Some(1000.0),
            ascii_format: Some(false),
        }],
    };

    let report = bridge.run_job(&spec)?;
    assert!(
        report.passed,
        "expected live Blender job to pass: {report:?}"
    );
    assert_eq!(report.imported_parts.len(), 2);
    assert_eq!(report.datum_checks.len(), 1);
    assert!(report.datum_checks[0].passed);

    let matrix = report
        .collision_matrix
        .as_ref()
        .ok_or("missing collision_matrix in report")?;
    assert!(matrix.passed);
    assert_eq!(matrix.collision_count, 0);
    assert_eq!(matrix.pairs.len(), 1);
    assert!((matrix.pairs[0].min_clearance_mm - 6.0).abs() < 0.05);

    assert_eq!(report.usbc_sweeps.len(), 1);
    assert!(report.usbc_sweeps[0].passed);

    assert_eq!(report.mesh_audits.len(), 1);
    assert!(report.mesh_audits[0].is_watertight);
    assert!(report.mesh_audits[0].passes_fdm_wall_thickness);
    assert!(report.mesh_audits[0].passes_cnc_wall_thickness);

    assert_eq!(report.renders.len(), 1);
    assert_eq!(report.renders[0].engine_used, "CYCLES");
    assert_eq!(report.renders[0].denoiser_used, "OPENIMAGEDENOISE");
    assert!(matches!(
        report.renders[0].compute_device_used.as_str(),
        "GPU" | "CPU"
    ));
    let png_bytes = fs::read(&render_png)?;
    assert!(png_bytes.starts_with(b"\x89PNG\r\n\x1a\n"));

    let glb_bytes = fs::read(&glb_out)?;
    assert!(glb_bytes.starts_with(b"glTF"));
    assert!(manifest_out.is_file());
    assert!(stl_out.is_file());
    Ok(())
}

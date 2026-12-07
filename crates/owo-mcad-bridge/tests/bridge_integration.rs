//! Integration tests for `owo-mcad-bridge` covering `env_clear()`, `--offline`, timeout kill,
//! structured error propagation, and live `build123d` round-trip verification.

use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use owo_cad_fs::{StagedTempDir, atomic_write_private, ensure_private_dir, resolve_staging_root};
use owo_mcad_bridge::{
    BambuBedPreset, BambuPlatePreset, BambuPlateRequest, BrepClashRequest, BuildMcadRequest,
    InspectStepRequest, McadBridgeConfig, McadBridgeError, McadBridgeResult, McadTarget,
    StepToGlbRequest, build_bambu_3mf_plate, build_mcad, check_brep_clash, convert_step_to_glb,
    inspect_step,
};

/// Resolves the workspace root from `CARGO_MANIFEST_DIR` without hardcoded user paths.
fn repo_root() -> McadBridgeResult<PathBuf> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .join("../..")
        .canonicalize()
        .map_err(|err| McadBridgeError::InvalidRequest {
            reason: format!("failed to resolve repo root: {err}"),
        })
}

/// Seeds a minimal generic user workspace (`pyproject.toml` + `python/{mcad_bridge,bambu_3mf}.py`).
fn seed_user_workspace(dir: &Path) -> McadBridgeResult<()> {
    let py_dir = ensure_private_dir(&dir.join("python"))?;
    atomic_write_private(dir, "pyproject.toml", b"[project]\nname = \"user-cad\"\n")?;
    atomic_write_private(&py_dir, "mcad_bridge.py", b"# stub\n")?;
    atomic_write_private(&py_dir, "bambu_3mf.py", b"# stub\n")?;
    Ok(())
}

/// Creates a staged private temp directory outside `/tmp` using `owo-cad-fs`.
fn create_test_staging_dir(root: &Path, prefix: &str) -> McadBridgeResult<StagedTempDir> {
    let staging_root = resolve_staging_root(root)?;
    let staged = StagedTempDir::create(&staging_root, prefix)?;
    Ok(staged)
}

/// Writes an executable shell script inside `dir` atomically with mode `0o700`.
fn write_executable_stub(dir: &Path, name: &str, body: &str) -> McadBridgeResult<PathBuf> {
    let stub_path = atomic_write_private(dir, name, body.as_bytes())?;
    fs::set_permissions(&stub_path, fs::Permissions::from_mode(0o700)).map_err(|err| {
        McadBridgeError::InvalidRequest {
            reason: format!("failed to chmod stub {}: {err}", stub_path.display()),
        }
    })?;
    Ok(stub_path)
}

#[test]
fn isolated_runner_clears_ambient_env_and_enforces_offline_allowlist() -> McadBridgeResult<()> {
    let root = repo_root()?;
    let staged = create_test_staging_dir(&root, "mcad-env-stub-")?;
    seed_user_workspace(staged.path())?;
    let report_file = staged.path().join("captured_env_and_args.txt");

    // macOS SIP strips DYLD_* when exec'ing /bin/sh; DYLD_FALLBACK_LIBRARY_PATH=/opt/homebrew/lib
    // is asserted directly on ProcessSpec in unit tests and exercised live via non-SIP uv.
    let stub_body = format!(
        "#!/bin/sh\n\
         set -eu\n\
         {{\n\
           echo \"ARGS=$*\"\n\
           echo \"UV_OFFLINE=${{UV_OFFLINE:-}}\"\n\
           echo \"UV_NO_SYNC=${{UV_NO_SYNC:-}}\"\n\
           echo \"PYTHONNOUSERSITE=${{PYTHONNOUSERSITE:-}}\"\n\
           echo \"OWO_ALLOWLIST_CHECK=${{OWO_ALLOWLIST_CHECK:-}}\"\n\
           echo \"CARGO=${{CARGO:-}}\"\n\
           echo \"CARGO_MANIFEST_DIR=${{CARGO_MANIFEST_DIR:-}}\"\n\
         }} > \"{}\"\n\
         printf '{{\"ok\":true,\"command\":\"inspect\",\"step_path\":\"/stub.step\",\"sha256\":\"00\",\"bytes\":1,\"manifold_solid_brep_count\":1,\"solid_count\":1,\"is_valid\":true,\"bbox\":{{\"min_mm\":[0,0,0],\"max_mm\":[1,1,1],\"size_mm\":[1,1,1]}},\"volume_mm3\":1.0}}\\n'\n",
        report_file.display()
    );
    let stub = write_executable_stub(staged.path(), "fake-uv.sh", &stub_body)?;

    let mut config =
        McadBridgeConfig::new(staged.path(), &stub).with_timeout(Duration::from_secs(60));
    config.extra_env.push((
        OsString::from("OWO_ALLOWLIST_CHECK"),
        OsString::from("present"),
    ));
    let response = inspect_step(
        &config,
        &InspectStepRequest {
            step_path: PathBuf::from("dummy.step"),
        },
    )?;
    assert_eq!(response.solid_count, 1);

    let captured =
        fs::read_to_string(&report_file).map_err(|err| McadBridgeError::InvalidRequest {
            reason: format!("failed to read stub output: {err}"),
        })?;
    assert!(
        captured.contains("--offline"),
        "expected --offline flag in uv args, got:\n{captured}"
    );
    assert!(
        captured.contains("UV_OFFLINE=1") && captured.contains("UV_NO_SYNC=1"),
        "expected UV_OFFLINE=1 and UV_NO_SYNC=1 in child env, got:\n{captured}"
    );
    assert!(
        captured.contains("PYTHONNOUSERSITE=1"),
        "expected PYTHONNOUSERSITE=1 in child env, got:\n{captured}"
    );
    assert!(
        captured.contains("OWO_ALLOWLIST_CHECK=present"),
        "expected explicit allowlist var in child env, got:\n{captured}"
    );
    assert!(
        captured.contains("CARGO=\n") && captured.contains("CARGO_MANIFEST_DIR=\n"),
        "expected ambient cargo env vars cleared by env_clear(), got:\n{captured}"
    );
    Ok(())
}

#[test]
fn timeout_kills_process_group_and_returns_typed_timed_out_error() -> McadBridgeResult<()> {
    let root = repo_root()?;
    let staged = create_test_staging_dir(&root, "mcad-timeout-stub-")?;
    seed_user_workspace(staged.path())?;
    let stub_body = "#!/bin/sh\n/bin/sleep 15 &\nwait\n";
    let stub = write_executable_stub(staged.path(), "hang-uv.sh", stub_body)?;

    let config =
        McadBridgeConfig::new(staged.path(), &stub).with_timeout(Duration::from_millis(150));
    let started = Instant::now();
    let result = inspect_step(
        &config,
        &InspectStepRequest {
            step_path: PathBuf::from("hang.step"),
        },
    );
    let elapsed = started.elapsed();

    assert!(
        matches!(result, Err(McadBridgeError::TimedOut { timeout_ms: 150 })),
        "expected McadBridgeError::TimedOut {{ timeout_ms: 150 }}, got {result:?}"
    );
    assert!(
        elapsed < Duration::from_secs(3),
        "process-group timeout took too long: {elapsed:?}"
    );
    Ok(())
}

#[test]
fn propagates_structured_bridge_error_and_rejects_malformed_json() -> McadBridgeResult<()> {
    let root = repo_root()?;
    let staged = create_test_staging_dir(&root, "mcad-err-stub-")?;
    seed_user_workspace(staged.path())?;

    let err_stub = write_executable_stub(
        staged.path(),
        "overflow-uv.sh",
        "#!/bin/sh\nprintf '{\"ok\":false,\"error_code\":\"PLATE_OVERFLOW\",\"message\":\"bed exceeded\"}\\n'\nexit 1\n",
    )?;
    let err_config =
        McadBridgeConfig::new(staged.path(), &err_stub).with_timeout(Duration::from_secs(60));
    let overflow_res = build_bambu_3mf_plate(
        &err_config,
        &BambuPlateRequest {
            preset: Some(BambuPlatePreset::Gate1CouponPlate),
            parts: Vec::new(),
            bed: BambuBedPreset::Bed180x180,
            margin_mm: Some(4.0),
            plate_name: None,
            output_3mf: staged.path().join("out.3mf"),
            output_step: None,
        },
    );
    match overflow_res {
        Err(McadBridgeError::BridgeError {
            error_code,
            message,
            exit_code,
            ..
        }) => {
            assert_eq!(error_code, "PLATE_OVERFLOW");
            assert_eq!(message, "bed exceeded");
            assert_eq!(exit_code, Some(1));
        }
        other => {
            return Err(McadBridgeError::InvalidRequest {
                reason: format!("expected BridgeError PLATE_OVERFLOW, got {other:?}"),
            });
        }
    }

    let corrupt_stub = write_executable_stub(
        staged.path(),
        "corrupt-uv.sh",
        "#!/bin/sh\nprintf 'not-valid-json\\n'\nexit 0\n",
    )?;
    let corrupt_config =
        McadBridgeConfig::new(staged.path(), &corrupt_stub).with_timeout(Duration::from_secs(60));
    let corrupt_res = inspect_step(
        &corrupt_config,
        &InspectStepRequest {
            step_path: PathBuf::from("corrupt.step"),
        },
    );
    assert!(
        matches!(corrupt_res, Err(McadBridgeError::InvalidResponse { .. })),
        "expected InvalidResponse, got {corrupt_res:?}"
    );

    let crash_stub = write_executable_stub(
        staged.path(),
        "crash-uv.sh",
        "#!/bin/sh\necho 'fatal stderr boom' >&2\nexit 2\n",
    )?;
    let crash_config =
        McadBridgeConfig::new(staged.path(), &crash_stub).with_timeout(Duration::from_secs(60));
    let crash_res = inspect_step(
        &crash_config,
        &InspectStepRequest {
            step_path: PathBuf::from("crash.step"),
        },
    );
    assert!(
        matches!(
            crash_res,
            Err(McadBridgeError::ProcessFailed {
                exit_code: Some(2),
                ..
            })
        ),
        "expected ProcessFailed exit_code=Some(2), got {crash_res:?}"
    );
    Ok(())
}

#[test]
fn live_build123d_round_trip_when_local_hardware_venv_present() -> McadBridgeResult<()> {
    let root = repo_root()?;
    let venv_python = root.join("hardware/.venv/bin/python");
    if !venv_python.is_file() {
        // Minimal CI runners (macos-15 rust job) do not pre-hydrate hardware/.venv.
        return Ok(());
    }
    let config = McadBridgeConfig::for_repo_root(&root)?.with_timeout(Duration::from_secs(120));

    let staged = create_test_staging_dir(&root, "mcad-live-rt-")?;
    let terminal_coupon =
        root.join("hardware/mcad/owo-terminal/pcbway/06-dock-test-coupon/OWO-V3-COUPON-001.step");
    let pad_coupon =
        root.join("hardware/mcad/owo-pad/pcbway/06-dock-test-coupon/OWO-PAD-COUPON-001.step");

    let inspected = inspect_step(
        &config,
        &InspectStepRequest {
            step_path: terminal_coupon.clone(),
        },
    )?;
    assert!(inspected.is_valid);
    assert!(inspected.solid_count >= 1);
    assert!(inspected.manifold_solid_brep_count >= 1);
    assert!(inspected.volume_mm3 > 1000.0);

    let glb_out = staged.path().join("coupon.glb");
    let glb_report = convert_step_to_glb(
        &config,
        &StepToGlbRequest {
            step_path: terminal_coupon.clone(),
            output_glb: glb_out.clone(),
            linear_deflection_mm: Some(0.02),
            angular_deflection_rad: Some(0.15),
        },
    )?;
    assert!(glb_out.is_file());
    let glb_bytes = fs::read(&glb_out).map_err(|err| McadBridgeError::InvalidRequest {
        reason: format!("failed to read generated GLB: {err}"),
    })?;
    assert!(glb_bytes.starts_with(b"glTF"));
    assert!((glb_report.scale_factor - 0.001).abs() < 1e-9);

    let plate_3mf = staged.path().join("gate1-coupons.3mf");
    let plate_step = staged.path().join("gate1-coupons.step");
    let plate_report = build_bambu_3mf_plate(
        &config,
        &BambuPlateRequest {
            preset: Some(BambuPlatePreset::Gate1CouponPlate),
            parts: Vec::new(),
            bed: BambuBedPreset::Bed256x256,
            margin_mm: Some(4.0),
            plate_name: Some("Gate 1 Coupon Plate".to_owned()),
            output_3mf: plate_3mf.clone(),
            output_step: Some(plate_step.clone()),
        },
    )?;
    assert!(plate_3mf.is_file());
    assert!(plate_step.is_file());
    assert_eq!(plate_report.parts.len(), 2);
    for part in &plate_report.parts {
        assert!(part.min_z_mm.abs() <= 1e-4);
        assert!((1..=4).contains(&part.extruder));
    }

    let clash_report = check_brep_clash(
        &config,
        &BrepClashRequest {
            step_paths: vec![terminal_coupon, pad_coupon],
            tolerance_mm3: Some(1e-4),
        },
    )?;
    assert_eq!(clash_report.pairs_checked, 1);

    let pad_out_dir = staged.path().join("pad-offline-pack");
    let build_report = build_mcad(
        &config,
        &BuildMcadRequest {
            target: McadTarget::Pad,
            output_dir: pad_out_dir.clone(),
            offline: true,
        },
    )?;
    assert_eq!(build_report.target, McadTarget::Pad);
    assert!(build_report.offline);
    assert!(pad_out_dir.join("FAB-NOTES-CNC.txt").is_file());
    assert!(pad_out_dir.join("mcad-manifest.json").is_file());
    Ok(())
}

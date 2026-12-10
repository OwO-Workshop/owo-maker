//! Unit tests for KiCad 10 `.kicad_jobset` CLI argument construction and fail-closed validation (GAP-5).

#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;

use owo_cad_fs::{StagedTempDir, resolve_staging_root};
use owo_kicad_compiler::{
    JobsetRunOptions, KicadCompilerError, KicadRunner, KicadRunnerConfig, build_jobset_run_args,
};

type TestResult = Result<(), String>;

#[test]
fn build_jobset_run_args_emits_exact_argv_array() {
    let project = Path::new("/workspace/board/demo.kicad_pro");
    let jobset = Path::new("/workspace/board/fab.kicad_jobset");

    let args_default = build_jobset_run_args(project, jobset, &JobsetRunOptions::default());
    assert_eq!(
        args_default,
        vec![
            OsString::from("jobset"),
            OsString::from("run"),
            OsString::from("--file"),
            OsString::from(jobset.as_os_str()),
            OsString::from(project.as_os_str()),
        ]
    );

    let args_full = build_jobset_run_args(
        project,
        jobset,
        &JobsetRunOptions {
            stop_on_error: true,
            output_name: Some("gerbers".to_owned()),
        },
    );
    assert_eq!(
        args_full,
        vec![
            OsString::from("jobset"),
            OsString::from("run"),
            OsString::from("--stop-on-error"),
            OsString::from("--file"),
            OsString::from(jobset.as_os_str()),
            OsString::from("--output"),
            OsString::from("gerbers"),
            OsString::from(project.as_os_str()),
        ]
    );
}

#[test]
fn jobset_options_validate_rejects_flag_and_path_injection() {
    for bad in ["", "--evil", "-f", "a/b", "a\\b", "out\nname", "out\0name"] {
        let opts = JobsetRunOptions {
            stop_on_error: false,
            output_name: Some(bad.to_owned()),
        };
        assert!(
            matches!(
                opts.validate(),
                Err(KicadCompilerError::InvalidInput { .. })
            ),
            "expected InvalidInput for output_name={bad:?}"
        );
    }

    let ok_opts = JobsetRunOptions {
        stop_on_error: true,
        output_name: Some("pcbway_release".to_owned()),
    };
    assert!(ok_opts.validate().is_ok());
}

#[test]
fn run_jobset_rejects_wrong_extensions_and_symlinks_fail_closed() -> TestResult {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let staging_root = resolve_staging_root(manifest_dir).map_err(|e| e.to_string())?;
    let temp = StagedTempDir::create(&staging_root, "jobset-unit-").map_err(|e| e.to_string())?;

    let runner = KicadRunner::with_unchecked_binary(
        "/usr/bin/true",
        KicadRunnerConfig::for_workspace(temp.path()),
    )
    .map_err(|e| e.to_string())?;

    let pro = temp.path().join("demo.kicad_pro");
    let jobset = temp.path().join("fab.kicad_jobset");
    let wrong_ext = temp.path().join("fab.txt");
    fs::write(&pro, "{}").map_err(|e| e.to_string())?;
    fs::write(&jobset, "{}").map_err(|e| e.to_string())?;
    fs::write(&wrong_ext, "{}").map_err(|e| e.to_string())?;

    // Wrong extension on jobset file must fail closed.
    let err_ext = runner.run_jobset(&pro, &wrong_ext, &JobsetRunOptions::default());
    assert!(
        matches!(err_ext, Err(KicadCompilerError::InvalidInput { .. })),
        "expected InvalidInput for non-.kicad_jobset file, got {err_ext:?}"
    );

    // Symlink on jobset file must fail closed.
    let link_jobset = temp.path().join("link.kicad_jobset");
    symlink(&jobset, &link_jobset).map_err(|e| e.to_string())?;
    let err_link = runner.run_jobset(&pro, &link_jobset, &JobsetRunOptions::default());
    assert!(
        matches!(err_link, Err(KicadCompilerError::InvalidInput { .. })),
        "expected InvalidInput for symlink jobset, got {err_link:?}"
    );

    Ok(())
}

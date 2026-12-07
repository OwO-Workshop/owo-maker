//! Integration tests for `owo-cad-fs` security, staging, and subprocess isolation primitives.

use std::collections::BTreeMap;
use std::error::Error;
use std::ffi::{CString, OsString};
use std::fs::{self, Permissions};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use owo_cad_fs::{
    CadFsError, ENV_OWO_CAD_TMPDIR, ENV_OWO_TMP_DIR, ENV_RUNNER_TEMP, PRIVATE_DIR_MODE,
    PRIVATE_FILE_MODE, ProcessSpec, StagedPrivateFile, StagedTempDir, WORKSPACE_FALLBACK_TMP_DIR,
    atomic_write_private, ensure_private_dir, read_bounded_private, resolve_staging_root_with_env,
    run_isolated_process, validate_safe_subpath,
};

type TestResult = Result<(), Box<dyn Error>>;

const POSIX_MODE_MASK: u32 = 0o7777;
static TEST_FIXTURE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Per-test isolated fixture root inside Cargo's target tmpdir (never `/tmp` or `/private/tmp`).
struct TestFixture {
    root: PathBuf,
}

impl TestFixture {
    fn new(name: &str) -> Result<Self, Box<dyn Error>> {
        let base = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
        fs::create_dir_all(&base)?;
        let seq = TEST_FIXTURE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let root = base.join(format!("owo-cad-fs-{name}-{pid}-{seq}"));
        if root.exists() {
            fs::remove_dir_all(&root)?;
        }
        fs::create_dir_all(&root)?;
        fs::set_permissions(&root, Permissions::from_mode(PRIVATE_DIR_MODE))?;
        let canonical = fs::canonicalize(&root)?;
        Ok(Self { root: canonical })
    }

    fn path(&self) -> &Path {
        &self.root
    }
}

impl Drop for TestFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn env_map(pairs: &[(&str, &Path)]) -> BTreeMap<String, OsString> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), v.as_os_str().to_os_string()))
        .collect()
}

fn lookup_from(map: &BTreeMap<String, OsString>) -> impl FnMut(&str) -> Option<OsString> + '_ {
    move |key| map.get(key).cloned()
}

#[test]
fn resolve_staging_root_precedence_and_workspace_fallback() -> TestResult {
    let fixture = TestFixture::new("precedence")?;
    let workspace = fixture.path().join("workspace");
    let cad_dir = fixture.path().join("cad-tmp");
    let owo_dir = fixture.path().join("owo-tmp");
    let runner_dir = fixture.path().join("runner-tmp");
    fs::create_dir_all(&workspace)?;

    let all_set = env_map(&[
        (ENV_OWO_CAD_TMPDIR, &cad_dir),
        (ENV_OWO_TMP_DIR, &owo_dir),
        (ENV_RUNNER_TEMP, &runner_dir),
    ]);
    let resolved_cad = resolve_staging_root_with_env(&workspace, lookup_from(&all_set))?;
    assert_eq!(resolved_cad, fs::canonicalize(&cad_dir)?);
    assert_eq!(
        fs::metadata(&resolved_cad)?.permissions().mode() & POSIX_MODE_MASK,
        PRIVATE_DIR_MODE
    );

    let owo_and_runner = env_map(&[
        (ENV_OWO_CAD_TMPDIR, Path::new("")),
        (ENV_OWO_TMP_DIR, &owo_dir),
        (ENV_RUNNER_TEMP, &runner_dir),
    ]);
    let resolved_owo = resolve_staging_root_with_env(&workspace, lookup_from(&owo_and_runner))?;
    assert_eq!(resolved_owo, fs::canonicalize(&owo_dir)?);

    let runner_only = env_map(&[(ENV_RUNNER_TEMP, &runner_dir)]);
    let resolved_runner = resolve_staging_root_with_env(&workspace, lookup_from(&runner_only))?;
    assert_eq!(resolved_runner, fs::canonicalize(&runner_dir)?);

    let none_set: BTreeMap<String, OsString> = BTreeMap::new();
    let resolved_fallback = resolve_staging_root_with_env(&workspace, lookup_from(&none_set))?;
    let expected_fallback = fs::canonicalize(workspace.join(WORKSPACE_FALLBACK_TMP_DIR))?;
    assert_eq!(resolved_fallback, expected_fallback);
    assert_eq!(
        fs::metadata(&resolved_fallback)?.permissions().mode() & POSIX_MODE_MASK,
        PRIVATE_DIR_MODE
    );

    Ok(())
}

#[test]
fn resolve_staging_root_rejects_system_tmp_relative_traversal_symlinks_and_022() -> TestResult {
    let fixture = TestFixture::new("rejections")?;
    let workspace = fixture.path().join("workspace");
    fs::create_dir_all(&workspace)?;

    for forbidden in [
        Path::new("/tmp"),
        Path::new("/tmp/owo-cad-test"),
        Path::new("/private/tmp"),
        Path::new("/private/tmp/owo-cad-test"),
    ] {
        let map = env_map(&[(ENV_OWO_CAD_TMPDIR, forbidden)]);
        let err = resolve_staging_root_with_env(&workspace, lookup_from(&map));
        assert!(
            matches!(err, Err(CadFsError::ForbiddenTempRoot { .. })),
            "expected ForbiddenTempRoot for {}, got {err:?}",
            forbidden.display()
        );
    }

    let relative_map = env_map(&[(ENV_OWO_CAD_TMPDIR, Path::new("relative/staging"))]);
    let rel_err = resolve_staging_root_with_env(&workspace, lookup_from(&relative_map));
    assert!(matches!(rel_err, Err(CadFsError::UnsafePath { .. })));

    let traversal_path = fixture.path().join("nested").join("..").join("escaped");
    let traversal_map = env_map(&[(ENV_OWO_CAD_TMPDIR, &traversal_path)]);
    let trav_err = resolve_staging_root_with_env(&workspace, lookup_from(&traversal_map));
    assert!(matches!(trav_err, Err(CadFsError::UnsafePath { .. })));

    let real_dir = fixture.path().join("real-dir");
    fs::create_dir_all(&real_dir)?;
    let link_dir = fixture.path().join("link-dir");
    symlink(&real_dir, &link_dir)?;
    let link_map = env_map(&[(ENV_OWO_CAD_TMPDIR, &link_dir)]);
    let link_err = resolve_staging_root_with_env(&workspace, lookup_from(&link_map));
    assert!(matches!(link_err, Err(CadFsError::SymlinkRejected { .. })));

    let wide_dir = fixture.path().join("group-writable");
    fs::create_dir_all(&wide_dir)?;
    fs::set_permissions(&wide_dir, Permissions::from_mode(0o770))?;
    let wide_map = env_map(&[(ENV_OWO_CAD_TMPDIR, &wide_dir)]);
    let wide_err = resolve_staging_root_with_env(&workspace, lookup_from(&wide_map));
    assert!(matches!(
        wide_err,
        Err(CadFsError::InsecurePermissions { .. })
    ));

    let link_to_tmp = fixture.path().join("sneaky-tmp");
    symlink(Path::new("/private/tmp"), &link_to_tmp)?;
    let nested_under_tmp_link = link_to_tmp.join("must-never-create");
    let sneaky_map = env_map(&[(ENV_OWO_CAD_TMPDIR, &nested_under_tmp_link)]);
    let sneaky_err = resolve_staging_root_with_env(&workspace, lookup_from(&sneaky_map));
    assert!(matches!(
        sneaky_err,
        Err(CadFsError::ForbiddenTempRoot { .. })
    ));
    assert!(!nested_under_tmp_link.exists());

    let dangling_link = fixture.path().join("dangling-link");
    symlink(fixture.path().join("nonexistent-target"), &dangling_link)?;
    let dangling_map = env_map(&[(ENV_OWO_CAD_TMPDIR, &dangling_link)]);
    let dangling_err = resolve_staging_root_with_env(&workspace, lookup_from(&dangling_map));
    assert!(matches!(
        dangling_err,
        Err(CadFsError::SymlinkRejected { .. })
    ));

    let dangling_tmp_link = fixture.path().join("dangling-tmp-link");
    symlink(Path::new("/private/tmp/does-not-exist"), &dangling_tmp_link)?;
    let dangling_tmp_map = env_map(&[(ENV_OWO_CAD_TMPDIR, &dangling_tmp_link)]);
    let dangling_tmp_err =
        resolve_staging_root_with_env(&workspace, lookup_from(&dangling_tmp_map));
    assert!(matches!(
        dangling_tmp_err,
        Err(CadFsError::ForbiddenTempRoot { .. })
    ));

    let trailing_slash_link = PathBuf::from(format!("{}/", link_dir.display()));
    let trailing_map = env_map(&[(ENV_OWO_CAD_TMPDIR, &trailing_slash_link)]);
    let trailing_err = resolve_staging_root_with_env(&workspace, lookup_from(&trailing_map));
    assert!(matches!(
        trailing_err,
        Err(CadFsError::SymlinkRejected { .. })
    ));

    Ok(())
}

#[test]
fn staged_temp_dir_creates_0700_and_cleans_up_recursively_on_drop() -> TestResult {
    let fixture = TestFixture::new("staged-dir")?;
    let parent = ensure_private_dir(&fixture.path().join("parent"))?;

    let created_path = {
        let staged = StagedTempDir::create(&parent, "pcb-run")?;
        let dir_path = staged.path().to_path_buf();
        let mode = fs::metadata(&dir_path)?.permissions().mode() & POSIX_MODE_MASK;
        assert_eq!(mode, PRIVATE_DIR_MODE);
        let nested = dir_path.join("nested");
        fs::create_dir(&nested)?;
        fs::write(nested.join("artifact.txt"), b"staging-bytes")?;
        assert!(nested.join("artifact.txt").exists());
        dir_path
    };

    assert!(!created_path.exists());

    let kept_path = StagedTempDir::create(&parent, "keep-run")?.keep();
    assert!(kept_path.exists());
    fs::remove_dir_all(&kept_path)?;

    let bad_prefix = StagedTempDir::create(&parent, "../escape");
    assert!(matches!(bad_prefix, Err(CadFsError::UnsafePath { .. })));

    Ok(())
}

#[test]
fn staged_private_file_enforces_0600_atomic_commit_drop_cleanup_and_symlink_rejection() -> TestResult
{
    let fixture = TestFixture::new("staged-file")?;
    let dir = ensure_private_dir(&fixture.path().join("out"))?;

    let abandoned_temp = {
        let staged = StagedPrivateFile::create(&dir)?;
        let temp_path = staged.temp_path().to_path_buf();
        let mode = fs::metadata(&temp_path)?.permissions().mode() & POSIX_MODE_MASK;
        assert_eq!(mode, PRIVATE_FILE_MODE);
        temp_path
    };
    assert!(!abandoned_temp.exists());

    let committed = atomic_write_private(&dir, "board.json", br#"{"ok":true}"#)?;
    assert_eq!(fs::read(&committed)?, br#"{"ok":true}"#);
    assert_eq!(
        fs::metadata(&committed)?.permissions().mode() & POSIX_MODE_MASK,
        PRIVATE_FILE_MODE
    );

    for bad_name in ["board.json/", "board.json/.", "./board.json"] {
        let bad_err = atomic_write_private(&dir, bad_name, b"bad");
        assert!(
            matches!(bad_err, Err(CadFsError::UnsafePath { .. })),
            "expected UnsafePath for filename `{bad_name}`, got {bad_err:?}"
        );
    }

    let forbidden_file = atomic_write_private(
        Path::new("/private/tmp/owo-cad-must-not-create"),
        "board.json",
        b"x",
    );
    assert!(matches!(
        forbidden_file,
        Err(CadFsError::ForbiddenTempRoot { .. })
    ));

    let decoy_target = fixture.path().join("decoy.txt");
    fs::write(&decoy_target, b"untouched")?;
    let symlink_target = dir.join("evil.json");
    symlink(&decoy_target, &symlink_target)?;

    let symlink_err = atomic_write_private(&dir, "evil.json", b"overwrite");
    assert!(matches!(
        symlink_err,
        Err(CadFsError::SymlinkRejected { .. })
    ));
    assert_eq!(fs::read(&decoy_target)?, b"untouched");

    Ok(())
}

#[test]
fn validate_safe_subpath_rejects_traversal_absolute_control_chars_and_symlinks() -> TestResult {
    let fixture = TestFixture::new("subpath")?;
    let root = ensure_private_dir(&fixture.path().join("root"))?;
    let sub = root.join("sub");
    fs::create_dir(&sub)?;

    let valid = validate_safe_subpath(&root, Path::new("sub/file.kicad_pcb"))?;
    assert_eq!(valid, root.join("sub/file.kicad_pcb"));

    for bad in [
        Path::new(""),
        Path::new("../escape"),
        Path::new("sub/../../escape"),
        Path::new("/absolute/path"),
        Path::new("./current"),
        Path::new("sub/./file"),
        Path::new("sub/."),
        Path::new("sub/file/"),
        Path::new("sub//file"),
        Path::new("bad\nname"),
        Path::new("bad\0name"),
    ] {
        let err = validate_safe_subpath(&root, bad);
        assert!(
            matches!(err, Err(CadFsError::UnsafePath { .. })),
            "expected UnsafePath for {}, got {err:?}",
            bad.display()
        );
    }

    let bad_root = fixture.path().join("root").join("..").join("root");
    assert!(matches!(
        validate_safe_subpath(&bad_root, Path::new("sub/file.kicad_pcb")),
        Err(CadFsError::UnsafePath { .. })
    ));

    let outside = fixture.path().join("outside");
    fs::create_dir(&outside)?;
    let link_sub = root.join("linked");
    symlink(&outside, &link_sub)?;
    let link_err = validate_safe_subpath(&root, Path::new("linked/secret.txt"));
    assert!(matches!(link_err, Err(CadFsError::SymlinkRejected { .. })));

    Ok(())
}

#[test]
fn read_bounded_private_enforces_cap_permissions_symlinks_and_fifos() -> TestResult {
    let fixture = TestFixture::new("bounded-read")?;
    let root = ensure_private_dir(&fixture.path().join("private"))?;

    atomic_write_private(&root, "exact.bin", b"12345678")?;
    let exact = read_bounded_private(&root, Path::new("exact.bin"), 8)?;
    assert_eq!(exact, b"12345678");

    for bad_rel in [Path::new("exact.bin/"), Path::new("exact.bin/.")] {
        let err = read_bounded_private(&root, bad_rel, 8);
        assert!(matches!(err, Err(CadFsError::UnsafePath { .. })));
    }

    let over_cap = read_bounded_private(&root, Path::new("exact.bin"), 7);
    assert!(matches!(
        over_cap,
        Err(CadFsError::PayloadTooLarge {
            actual_bytes: 8,
            max_bytes: 7
        })
    ));

    let loose = root.join("loose.bin");
    fs::write(&loose, b"abc")?;
    fs::set_permissions(&loose, Permissions::from_mode(0o644))?;
    let loose_err = read_bounded_private(&root, Path::new("loose.bin"), 16);
    assert!(matches!(
        loose_err,
        Err(CadFsError::InsecurePermissions { .. })
    ));

    let wide_sub = root.join("wide-sub");
    fs::create_dir(&wide_sub)?;
    atomic_write_private(&wide_sub, "inner.bin", b"secret")?;
    fs::set_permissions(&wide_sub, Permissions::from_mode(0o777))?;
    let wide_sub_err = read_bounded_private(&root, Path::new("wide-sub/inner.bin"), 16);
    assert!(matches!(
        wide_sub_err,
        Err(CadFsError::InsecurePermissions { .. })
    ));

    let link_file = root.join("link.bin");
    symlink(root.join("exact.bin"), &link_file)?;
    let link_err = read_bounded_private(&root, Path::new("link.bin"), 16);
    assert!(matches!(link_err, Err(CadFsError::SymlinkRejected { .. })));

    let fifo_path = root.join("named.fifo");
    let c_fifo = CString::new(fifo_path.as_os_str().as_encoded_bytes())?;
    // SAFETY: `c_fifo` is a valid NUL-terminated path inside the test fixture.
    let mkfifo_rc = unsafe { libc::mkfifo(c_fifo.as_ptr(), PRIVATE_FILE_MODE as libc::mode_t) };
    assert_eq!(mkfifo_rc, 0);
    let fifo_err = read_bounded_private(&root, Path::new("named.fifo"), 16);
    assert!(matches!(fifo_err, Err(CadFsError::UnsafePath { .. })));

    Ok(())
}

#[test]
fn run_isolated_process_clears_env_and_applies_explicit_allowlist() -> TestResult {
    let mut spec = ProcessSpec::new("/usr/bin/env", Duration::from_secs(5));
    spec.env_allowlist = vec![(
        OsString::from("OWO_CAD_ALLOWLIST_PROBE"),
        OsString::from("verified"),
    )];

    let output = run_isolated_process(&spec)?;
    assert!(output.success());
    let stdout = String::from_utf8(output.stdout)?;
    assert!(stdout.contains("OWO_CAD_ALLOWLIST_PROBE=verified"));
    assert!(!stdout.contains("HOME="));
    assert!(!stdout.contains("USER="));
    assert!(!stdout.contains("PATH="));

    Ok(())
}

#[test]
fn run_isolated_process_terminates_hung_process_group_on_timeout() -> TestResult {
    let fixture = TestFixture::new("proc-timeout")?;
    let pid_file = fixture.path().join("grandchild.pid");

    let mut spec = ProcessSpec::new("/bin/sh", Duration::from_millis(400));
    spec.kill_grace_period = Duration::from_millis(150);
    spec.args = vec![
        OsString::from("-c"),
        OsString::from("trap '' TERM; /bin/sleep 30 & echo $! > \"$1\"; wait"),
        OsString::from("sh"),
        pid_file.as_os_str().to_os_string(),
    ];

    let started = Instant::now();
    let result = run_isolated_process(&spec);
    let elapsed = started.elapsed();

    assert!(matches!(result, Err(CadFsError::ProcessTimedOut { .. })));
    assert!(
        elapsed < Duration::from_secs(5),
        "timeout kill took too long: {elapsed:?}"
    );

    let pid_text = fs::read_to_string(&pid_file)?;
    let grandchild_pid = pid_text.trim().parse::<i32>()?;
    // Give the kernel a short slice to finish reaping the killed process group.
    std::thread::sleep(Duration::from_millis(50));
    // SAFETY: `kill(pid, 0)` only probes process existence without sending a signal.
    let probe_rc = unsafe { libc::kill(grandchild_pid, 0) };
    assert_ne!(probe_rc, 0, "grandchild process {grandchild_pid} survived");

    Ok(())
}

#[test]
fn run_isolated_process_enforces_timeout_when_parent_exits_leaving_grandchild_holding_pipe()
-> TestResult {
    let fixture = TestFixture::new("orphan-pipe")?;
    let pid_file = fixture.path().join("orphan.pid");

    let mut spec = ProcessSpec::new("/bin/sh", Duration::from_millis(350));
    spec.kill_grace_period = Duration::from_millis(100);
    spec.args = vec![
        OsString::from("-c"),
        OsString::from("/bin/sleep 30 & echo $! > \"$1\"; exit 0"),
        OsString::from("sh"),
        pid_file.as_os_str().to_os_string(),
    ];

    let started = Instant::now();
    let result = run_isolated_process(&spec);
    let elapsed = started.elapsed();

    assert!(matches!(result, Err(CadFsError::ProcessTimedOut { .. })));
    assert!(
        elapsed < Duration::from_secs(5),
        "orphan pipe timeout took too long: {elapsed:?}"
    );

    let pid_text = fs::read_to_string(&pid_file)?;
    let orphan_pid = pid_text.trim().parse::<i32>()?;
    std::thread::sleep(Duration::from_millis(50));
    // SAFETY: `kill(pid, 0)` only probes process existence without sending a signal.
    let probe_rc = unsafe { libc::kill(orphan_pid, 0) };
    assert_ne!(probe_rc, 0, "orphan grandchild {orphan_pid} survived");

    Ok(())
}

#[test]
fn run_isolated_process_enforces_stdout_and_stderr_byte_caps() -> TestResult {
    let mut exact_spec = ProcessSpec::new("/bin/sh", Duration::from_secs(5));
    exact_spec.args = vec![OsString::from("-c"), OsString::from("printf '12345678'")];
    exact_spec.max_stdout_bytes = 8;
    let exact_out = run_isolated_process(&exact_spec)?;
    assert!(exact_out.success());
    assert_eq!(exact_out.stdout, b"12345678");

    let mut over_stdout = exact_spec.clone();
    over_stdout.max_stdout_bytes = 7;
    let over_stdout_err = run_isolated_process(&over_stdout);
    assert!(matches!(
        over_stdout_err,
        Err(CadFsError::OutputExceededLimit {
            stream: "stdout",
            max_bytes: 7
        })
    ));

    let mut over_stderr = ProcessSpec::new("/bin/sh", Duration::from_secs(5));
    over_stderr.args = vec![
        OsString::from("-c"),
        OsString::from("printf 'err-overflow' >&2"),
    ];
    over_stderr.max_stderr_bytes = 4;
    let over_stderr_err = run_isolated_process(&over_stderr);
    assert!(matches!(
        over_stderr_err,
        Err(CadFsError::OutputExceededLimit {
            stream: "stderr",
            max_bytes: 4
        })
    ));

    Ok(())
}

#[test]
fn run_isolated_process_rejects_invalid_specs_and_captures_nonzero_exit() -> TestResult {
    let empty_program = ProcessSpec::new("", Duration::from_secs(1));
    assert!(matches!(
        run_isolated_process(&empty_program),
        Err(CadFsError::InvalidCommand { .. })
    ));

    let zero_timeout = ProcessSpec::new("/usr/bin/true", Duration::ZERO);
    assert!(matches!(
        run_isolated_process(&zero_timeout),
        Err(CadFsError::InvalidCommand { .. })
    ));

    let mut bad_env_key = ProcessSpec::new("/usr/bin/true", Duration::from_secs(1));
    bad_env_key.env_allowlist = vec![(OsString::from("BAD=KEY"), OsString::from("1"))];
    assert!(matches!(
        run_isolated_process(&bad_env_key),
        Err(CadFsError::InvalidCommand { .. })
    ));

    let mut ctrl_env_key = ProcessSpec::new("/usr/bin/true", Duration::from_secs(1));
    ctrl_env_key.env_allowlist = vec![(OsString::from("BAD\nKEY"), OsString::from("1"))];
    assert!(matches!(
        run_isolated_process(&ctrl_env_key),
        Err(CadFsError::InvalidCommand { .. })
    ));

    let mut nul_env_val = ProcessSpec::new("/usr/bin/true", Duration::from_secs(1));
    nul_env_val.env_allowlist = vec![(OsString::from("GOOD_KEY"), OsString::from("a\0b"))];
    assert!(matches!(
        run_isolated_process(&nul_env_val),
        Err(CadFsError::InvalidCommand { .. })
    ));

    let mut nul_arg = ProcessSpec::new("/usr/bin/true", Duration::from_secs(1));
    nul_arg.args = vec![OsString::from("bad\0arg")];
    assert!(matches!(
        run_isolated_process(&nul_arg),
        Err(CadFsError::InvalidCommand { .. })
    ));

    let mut bad_working_dir = ProcessSpec::new("/usr/bin/true", Duration::from_secs(1));
    bad_working_dir.working_dir = Some(PathBuf::from("../escape"));
    assert!(matches!(
        run_isolated_process(&bad_working_dir),
        Err(CadFsError::InvalidCommand { .. })
    ));

    let mut nonzero = ProcessSpec::new("/bin/sh", Duration::from_secs(5));
    nonzero.args = vec![
        OsString::from("-c"),
        OsString::from("printf 'out'; printf 'err' >&2; exit 42"),
    ];
    let output = run_isolated_process(&nonzero)?;
    assert!(!output.success());
    assert_eq!(output.exit_code, Some(42));
    assert_eq!(output.signal, None);
    assert_eq!(output.stdout, b"out");
    assert_eq!(output.stderr, b"err");

    Ok(())
}

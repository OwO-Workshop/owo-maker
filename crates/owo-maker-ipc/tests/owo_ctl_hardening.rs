//! Hardening regression tests for `owo-maker-ipc` deduplicated onto `.owo-spec/crates/owo-ctl`:
//! - All-zero and `INVALID_AUDIT_TOKEN` (`[u32::MAX; 8]`) rejection + `libbsm` `pidversion` & offline `Security.framework` code signing
//! - `_CS_DARWIN_USER_TEMP_DIR` fallback when `SUN_LEN > 103` bytes (never `/tmp` or `$TMPDIR`)
//! - `flock`-guarded bind preventing concurrent listener takeover and stale-socket TOCTOU
//! - `O_DIRECTORY | O_NOFOLLOW` + `fchmod(0o700)` auto-tightening of user-owned `0755` parent dir

use std::ffi::OsString;
use std::fs;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

use owo_cad_fs::{StagedTempDir, resolve_staging_root};
use owo_maker_ipc::{
    INVALID_AUDIT_TOKEN, IpcError, MAX_SUN_PATH_BYTES, UnixIpcListener, connect_verified,
    default_control_socket_path_with_env_and_darwin_tmp, validate_audit_token_fields, verify_peer,
    verify_private_dir,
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

#[test]
fn peer_auth_rejects_all_zero_and_invalid_audit_token_and_verifies_bsm_and_codesign()
-> Result<(), String> {
    let zero_token = [0u32; 8];
    assert!(
        matches!(
            validate_audit_token_fields(&zero_token, 501, Some(20), Some(1234)),
            Err(IpcError::PeerVerification(_))
        ),
        "all-zero audit token must fail closed"
    );
    assert!(
        matches!(
            validate_audit_token_fields(&INVALID_AUDIT_TOKEN, 501, Some(20), Some(1234)),
            Err(IpcError::PeerVerification(_))
        ),
        "INVALID_AUDIT_TOKEN ([u32::MAX; 8]) must fail closed"
    );

    let (a, _b) = UnixStream::pair().map_err(|e| format!("UnixStream::pair: {e}"))?;
    let creds = verify_peer(a.as_raw_fd()).map_err(|e| format!("verify_peer: {e}"))?;
    assert_eq!(creds.pid, Some(std::process::id() as i32));
    assert!(
        creds.pidversion > 0,
        "expected positive libbsm pidversion, got {}",
        creds.pidversion
    );
    let cs = creds
        .code_signing
        .as_ref()
        .ok_or("expected offline Security.framework code signing identity")?;
    assert!(cs.is_valid, "expected valid local process code signature");

    Ok(())
}

#[test]
fn control_socket_path_uses_darwin_user_temp_dir_fallback_and_never_tmp() -> Result<(), String> {
    let long_home = "/home/a_very_long_macos_home_directory_name_exceeding_sixty_one_bytes";
    let darwin_tmp = Path::new("/var/folders/ab/cdef0123456789/T");

    let resolved = default_control_socket_path_with_env_and_darwin_tmp(
        |key| match key {
            "HOME" => Some(OsString::from(long_home)),
            "TMPDIR" => Some(OsString::from("/tmp")),
            _ => None,
        },
        Some(darwin_tmp),
    )
    .map_err(|e| format!("expected darwin_user_temp_dir fallback: {e}"))?;

    assert_eq!(resolved, darwin_tmp.join("owo/maker/control.sock"));
    assert!(resolved.as_os_str().len() <= MAX_SUN_PATH_BYTES);

    // Without _CS_DARWIN_USER_TEMP_DIR, never fall back to $TMPDIR or /tmp.
    let no_fallback = default_control_socket_path_with_env_and_darwin_tmp(
        |key| match key {
            "HOME" => Some(OsString::from(long_home)),
            "TMPDIR" => Some(OsString::from("/tmp")),
            _ => None,
        },
        None,
    );
    assert!(
        matches!(no_fallback, Err(IpcError::InvalidPath { .. })),
        "must fail closed without _CS_DARWIN_USER_TEMP_DIR"
    );

    // Reject /tmp and /private/tmp even if injected as fallback.
    for forbidden in ["/tmp", "/private/tmp"] {
        let res = default_control_socket_path_with_env_and_darwin_tmp(
            |key| match key {
                "HOME" => Some(OsString::from(long_home)),
                _ => None,
            },
            Some(Path::new(forbidden)),
        );
        assert!(
            matches!(res, Err(IpcError::InvalidPath { .. })),
            "must reject forbidden temp root {forbidden}"
        );
    }

    // Long invalid OWO_RUNTIME_DIR (e.g. /tmp/... or ..) must fail closed, never fall back.
    let long_tmp =
        "/tmp/a_very_long_forbidden_runtime_directory_name_exceeding_one_hundred_bytes_path";
    let rejected_long_tmp = default_control_socket_path_with_env_and_darwin_tmp(
        |key| match key {
            "OWO_RUNTIME_DIR" => Some(OsString::from(long_tmp)),
            _ => None,
        },
        Some(darwin_tmp),
    );
    assert!(
        matches!(rejected_long_tmp, Err(IpcError::InvalidPath { .. })),
        "long /tmp OWO_RUNTIME_DIR must fail closed instead of falling back"
    );

    // Short HOME continues to resolve to ~/Library/Application Support/owo/maker/control.sock.
    let short_home = "/home/tester";
    let normal = default_control_socket_path_with_env_and_darwin_tmp(
        |key| match key {
            "HOME" => Some(OsString::from(short_home)),
            _ => None,
        },
        Some(darwin_tmp),
    )
    .map_err(|e| format!("short home failed: {e}"))?;
    assert_eq!(
        normal,
        PathBuf::from("/home/tester/Library/Application Support/owo/maker/control.sock")
    );

    Ok(())
}

#[test]
fn flock_prevents_concurrent_takeover_recovers_stale_socket_and_tightens_0755_dir()
-> Result<(), String> {
    let temp = new_staged_dir("flock")?;
    let sock_dir = temp.path().join("m");
    fs::create_dir_all(&sock_dir).map_err(|e| format!("mkdir: {e}"))?;
    fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o755))
        .map_err(|e| format!("chmod 0755: {e}"))?;

    // verify_private_dir still refuses 0755 fail-closed.
    assert!(matches!(
        verify_private_dir(&sock_dir),
        Err(IpcError::InsecurePermissions { .. })
    ));

    let sock_path = sock_dir.join("control.sock");

    // Leave a stale socket on disk (std UnixListener does not unlink on drop).
    {
        let _stale = UnixListener::bind(&sock_path).map_err(|e| format!("bind stale: {e}"))?;
    }
    assert!(sock_path.exists(), "stale socket should exist on disk");

    // UnixIpcListener::bind auto-tightens 0755 -> 0700 and unlinks stale socket under flock.
    let listener = UnixIpcListener::bind(&sock_path)
        .map_err(|e| format!("bind over stale socket failed: {e}"))?;
    let dir_mode = fs::symlink_metadata(&sock_dir)
        .map_err(|e| format!("stat dir: {e}"))?
        .mode()
        & 0o7777;
    assert_eq!(dir_mode, 0o700, "0755 parent dir must be tightened to 0700");

    // Second concurrent bind MUST fail closed because the exclusive flock is held.
    let second = UnixIpcListener::bind(&sock_path);
    assert!(
        matches!(second, Err(IpcError::InvalidPath { .. })),
        "concurrent listener bind must fail closed under flock"
    );

    // Verified client connect + accept round-trip still works.
    let sock_clone = sock_path.clone();
    let client_handle = std::thread::spawn(move || {
        connect_verified(&sock_clone, Duration::from_secs(5)).map(|(_, peer)| peer)
    });
    let (_stream, server_peer) = listener
        .accept_verified()
        .map_err(|e| format!("accept_verified: {e}"))?;
    let client_peer = client_handle
        .join()
        .map_err(|_| "client thread panicked".to_owned())?
        .map_err(|e| format!("connect_verified: {e}"))?;
    assert_eq!(server_peer.uid, client_peer.uid);
    assert!(server_peer.pidversion > 0);
    assert!(
        client_peer
            .code_signing
            .as_ref()
            .is_some_and(|c| c.is_valid)
    );

    Ok(())
}

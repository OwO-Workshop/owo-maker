//! Hardened `0700`/`0600` macOS `AF_UNIX` IPC listener, verified client connector, and connection gate
//! backed by `.owo-spec/crates/owo-ctl`.

use std::ffi::OsString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

pub use owo_ctl::MAX_SUN_PATH_BYTES;

use crate::error::IpcError;
use crate::peer::{PeerCredentials, default_peer_auth_policy};
use crate::rpc::{ServiceHandler, serve_rpc_connection};

/// Maximum concurrent Service RPC v1 client connections served simultaneously.
pub const MAX_CONNECTIONS: usize = 16;

/// Default per-connection I/O timeout for Service RPC v1 handlers (360 s).
pub const DEFAULT_CONNECTION_IO_TIMEOUT: Duration = Duration::from_secs(360);

/// Environment variable overriding `~/Library/Application Support/owo` for runtime sockets and state.
pub const ENV_OWO_RUNTIME_DIR: &str = "OWO_RUNTIME_DIR";

/// Forbidden shared system temp roots rejected fail-closed (`ADR-0014` / `security.md`).
const FORBIDDEN_TEMP_ROOTS: [&str; 2] = ["/tmp", "/private/tmp"];

fn runtime_maker_dir_with_env<F>(mut get_env: F, label: &str) -> Result<PathBuf, IpcError>
where
    F: FnMut(&str) -> Option<OsString>,
{
    let base = if let Some(runtime_dir) = get_env(ENV_OWO_RUNTIME_DIR).filter(|v| !v.is_empty()) {
        PathBuf::from(runtime_dir)
    } else {
        let home =
            get_env("HOME")
                .filter(|v| !v.is_empty())
                .ok_or_else(|| IpcError::InvalidPath {
                    path: String::new(),
                    reason: format!("HOME is not set; cannot resolve default {label}"),
                })?;
        PathBuf::from(home)
            .join("Library")
            .join("Application Support")
            .join("owo")
    };
    Ok(base.join("maker"))
}

/// Resolves the default `0600` Service RPC v1 socket path:
/// `$OWO_RUNTIME_DIR/maker/control.sock` or `~/Library/Application Support/owo/maker/control.sock`,
/// falling back to `<confstr(_CS_DARWIN_USER_TEMP_DIR)>/owo/maker/control.sock` when `SUN_LEN > 103`.
pub fn default_control_socket_path() -> Result<PathBuf, IpcError> {
    default_control_socket_path_with_env(|key| std::env::var_os(key))
}

/// Resolves the default control socket path using an injectable environment lookup seam.
pub fn default_control_socket_path_with_env<F>(get_env: F) -> Result<PathBuf, IpcError>
where
    F: FnMut(&str) -> Option<OsString>,
{
    let darwin_tmp = owo_ctl::darwin_user_temp_dir();
    default_control_socket_path_with_env_and_darwin_tmp(get_env, darwin_tmp.as_deref())
}

/// Pure, testable resolver backing [`default_control_socket_path`] with injectable
/// `_CS_DARWIN_USER_TEMP_DIR` fallback (never `/tmp` or `$TMPDIR`).
pub fn default_control_socket_path_with_env_and_darwin_tmp<F>(
    get_env: F,
    darwin_user_temp_dir: Option<&Path>,
) -> Result<PathBuf, IpcError>
where
    F: FnMut(&str) -> Option<OsString>,
{
    let primary = runtime_maker_dir_with_env(get_env, "control.sock path")?.join("control.sock");
    validate_path_hygiene(&primary, "control.sock path")?;
    if primary.as_os_str().as_bytes().len() <= MAX_SUN_PATH_BYTES {
        owo_ctl::validate_socket_path(&primary)?;
        return Ok(primary);
    }

    if let Some(tmp_dir) = darwin_user_temp_dir
        && !tmp_dir.as_os_str().is_empty()
    {
        let fallback = tmp_dir.join("owo").join("maker").join("control.sock");
        validate_socket_path(&fallback)?;
        return Ok(fallback);
    }

    Err(IpcError::InvalidPath {
        path: primary.display().to_string(),
        reason: format!(
            "socket path exceeds {MAX_SUN_PATH_BYTES}-byte sun_path limit and no valid _CS_DARWIN_USER_TEMP_DIR fallback is available"
        ),
    })
}

/// Resolves the default approvals state directory:
/// `$OWO_RUNTIME_DIR/maker/approvals` or `~/Library/Application Support/owo/maker/approvals`.
pub fn default_approvals_dir() -> Result<PathBuf, IpcError> {
    default_approvals_dir_with_env(|key| std::env::var_os(key))
}

/// Resolves the default approvals directory using an injectable environment lookup seam.
pub fn default_approvals_dir_with_env<F>(get_env: F) -> Result<PathBuf, IpcError>
where
    F: FnMut(&str) -> Option<OsString>,
{
    let dir = runtime_maker_dir_with_env(get_env, "approvals directory")?.join("approvals");
    validate_path_hygiene(&dir, "approvals directory")?;
    Ok(dir)
}

/// Validates lexical path hygiene (non-empty, no NUL/control chars, no `..`, no `/tmp`).
pub(crate) fn validate_path_hygiene(path: &Path, label: &str) -> Result<(), IpcError> {
    let raw_bytes = path.as_os_str().as_bytes();
    if raw_bytes.is_empty() {
        return Err(IpcError::InvalidPath {
            path: String::new(),
            reason: format!("{label} is empty"),
        });
    }
    if raw_bytes.iter().any(|&b| b == 0 || b < 0x20 || b == 0x7f) {
        return Err(IpcError::InvalidPath {
            path: path.display().to_string(),
            reason: format!("{label} contains NUL or control characters"),
        });
    }
    if let Some(utf8) = path.to_str()
        && utf8.chars().any(char::is_control)
    {
        return Err(IpcError::InvalidPath {
            path: path.display().to_string(),
            reason: format!("{label} contains Unicode control characters"),
        });
    }
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(IpcError::InvalidPath {
                path: path.display().to_string(),
                reason: format!("{label} contains disallowed '..' traversal"),
            });
        }
    }
    for forbidden in FORBIDDEN_TEMP_ROOTS {
        if path.starts_with(Path::new(forbidden)) {
            return Err(IpcError::InvalidPath {
                path: path.display().to_string(),
                reason: format!("{label} targets forbidden shared system temp root '{forbidden}'"),
            });
        }
    }
    Ok(())
}

/// Validates a Unix socket path against traversal (`..`), NUL/control bytes, forbidden `/tmp` roots,
/// and the macOS `sun_path` cap via `owo-ctl`.
pub fn validate_socket_path(path: &Path) -> Result<(), IpcError> {
    validate_path_hygiene(path, "socket path")?;
    owo_ctl::validate_socket_path(path).map_err(IpcError::from)
}

/// Verifies that a private directory is non-symlink, owned by `geteuid()`, and mode `0700`
/// (rejecting group, world, and special setuid/setgid/sticky bits).
pub fn verify_private_dir(dir: &Path) -> Result<(), IpcError> {
    owo_ctl::verify_socket_dir(dir)?;
    let meta = fs::symlink_metadata(dir).map_err(|source| IpcError::Io {
        path: dir.to_path_buf(),
        source,
    })?;
    let mode = meta.mode() & 0o7777;
    if mode & 0o7077 != 0 {
        return Err(IpcError::InsecurePermissions {
            path: dir.to_path_buf(),
            mode,
            uid: meta.uid(),
            expected_uid: crate::peer::current_euid(),
            reason: "directory exposes group, world, or special permission bits (must be 0700)"
                .into(),
        });
    }
    Ok(())
}

/// Verifies an existing socket path via `lstat`: non-symlink, `S_IFSOCK`, owned by `geteuid()`,
/// and mode `0600` (rejecting execute, group, world, and special bits).
pub fn verify_socket_file(path: &Path) -> Result<(), IpcError> {
    validate_path_hygiene(path, "socket path")?;
    owo_ctl::verify_socket_file(path)?;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        verify_private_dir(parent)?;
    }
    let meta = fs::symlink_metadata(path).map_err(|source| IpcError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mode = meta.mode() & 0o7777;
    if mode & 0o7177 != 0 {
        return Err(IpcError::InsecurePermissions {
            path: path.to_path_buf(),
            mode,
            uid: meta.uid(),
            expected_uid: crate::peer::current_euid(),
            reason:
                "socket exposes execute, group, world, or special permission bits (must be 0600)"
                    .into(),
        });
    }
    Ok(())
}

/// Strict `0700`/`0600` `flock`-guarded macOS `AF_UNIX` server listener backed by `owo-ctl`
/// that sets `SO_NOSIGPIPE` and authenticates every accepted peer.
pub struct UnixIpcListener {
    inner: owo_ctl::CtlUnixListener,
}

impl UnixIpcListener {
    /// Binds a `0600` `AF_UNIX` socket inside a verified `0700` non-symlink directory,
    /// holding an exclusive `flock(LOCK_EX | LOCK_NB)` lockfile and auto-tightening user-owned
    /// `0755` parent directories to `0700` via `O_DIRECTORY | O_NOFOLLOW` + `fchmod`.
    pub fn bind(path: &Path) -> Result<Self, IpcError> {
        validate_path_hygiene(path, "socket path")?;
        let inner = owo_ctl::CtlUnixListener::bind_with_policy(path, default_peer_auth_policy())?;
        Ok(Self { inner })
    }

    /// Returns the bound socket path.
    #[must_use]
    pub fn path(&self) -> &Path {
        self.inner.path()
    }

    /// Returns the underlying raw file descriptor for `owo_ctl::wait_ready` (`kqueue`).
    #[must_use]
    pub fn as_raw_fd(&self) -> std::os::fd::RawFd {
        self.inner.as_raw_fd()
    }

    /// Toggles non-blocking mode on the listener socket.
    pub fn set_nonblocking(&self, nonblocking: bool) -> Result<(), IpcError> {
        self.inner
            .set_nonblocking(nonblocking)
            .map_err(IpcError::from)
    }

    /// Accepts one connection, sets `SO_NOSIGPIPE`, and verifies peer credentials via `owo-ctl`.
    pub fn accept_verified(&self) -> Result<(UnixStream, PeerCredentials), IpcError> {
        let (stream, peer) = self.inner.accept_verified()?;
        Ok((stream, PeerCredentials::from(peer)))
    }
}

/// Connects to a verified `0600` `AF_UNIX` socket, sets `SO_NOSIGPIPE` and timeouts,
/// and authenticates the server peer via `owo-ctl`.
pub fn connect_verified(
    path: &Path,
    timeout: Duration,
) -> Result<(UnixStream, PeerCredentials), IpcError> {
    validate_path_hygiene(path, "socket path")?;
    let (stream, peer) =
        owo_ctl::connect_verified_with_policy(path, timeout, &default_peer_auth_policy())?;
    Ok((stream, PeerCredentials::from(peer)))
}

/// Counts live Service RPC v1 connections against a fixed concurrency ceiling.
#[derive(Debug, Clone)]
pub struct ConnectionGate {
    active: Arc<AtomicUsize>,
    max: usize,
}

/// RAII permit held for one active connection; decrements the live counter on drop.
#[derive(Debug)]
pub struct ConnectionPermit(Arc<AtomicUsize>);

impl Drop for ConnectionPermit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl ConnectionGate {
    /// Creates a gate allowing at most `max` simultaneous connections.
    #[must_use]
    pub fn new(max: usize) -> Self {
        Self {
            active: Arc::new(AtomicUsize::new(0)),
            max,
        }
    }

    /// Returns the number of currently active connections holding permits from this gate.
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.active.load(Ordering::SeqCst)
    }

    /// Attempts to acquire a connection permit, returning `None` if at capacity.
    #[must_use]
    pub fn try_enter(&self) -> Option<ConnectionPermit> {
        let mut current = self.active.load(Ordering::SeqCst);
        while current < self.max {
            match self.active.compare_exchange(
                current,
                current + 1,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => return Some(ConnectionPermit(Arc::clone(&self.active))),
                Err(seen) => current = seen,
            }
        }
        None
    }
}

/// Accepts one verified peer and serves Service RPC v1 on a dedicated thread with `io_timeout`.
///
/// Returns `Ok(None)` when `gate` is full, closing the excess connection immediately.
pub fn serve_next<H>(
    listener: &UnixIpcListener,
    handler: &Arc<H>,
    gate: &ConnectionGate,
    io_timeout: Duration,
) -> Result<Option<JoinHandle<()>>, IpcError>
where
    H: ServiceHandler + Send + Sync + 'static,
{
    let (stream, peer) = listener.accept_verified()?;
    let Some(permit) = gate.try_enter() else {
        return Ok(None);
    };
    stream.set_read_timeout(Some(io_timeout))?;
    stream.set_write_timeout(Some(io_timeout))?;
    let handler = Arc::clone(handler);
    Ok(Some(thread::spawn(move || {
        let _permit = permit;
        let _ = serve_rpc_connection(stream, &peer, handler.as_ref());
    })))
}

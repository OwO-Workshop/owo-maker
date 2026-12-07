//! Hardened `0700`/`0600` macOS `AF_UNIX` IPC listener, verified client connector, and connection gate.

use std::ffi::OsString;
use std::fs::{self, DirBuilder};
use std::io::ErrorKind;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::error::IpcError;
use crate::peer::{PeerCredentials, current_euid, verify_peer};
use crate::rpc::{ServiceHandler, serve_rpc_connection};

/// macOS `sockaddr_un.sun_path` capacity minus trailing NUL byte.
pub const MAX_SUN_PATH_BYTES: usize = 103;

/// Maximum concurrent Service RPC v1 client connections served simultaneously.
pub const MAX_CONNECTIONS: usize = 16;

/// Default per-connection I/O timeout for Service RPC v1 handlers (360 s).
pub const DEFAULT_CONNECTION_IO_TIMEOUT: Duration = Duration::from_secs(360);

/// Environment variable overriding `~/Library/Application Support/owo` for runtime sockets and state.
pub const ENV_OWO_RUNTIME_DIR: &str = "OWO_RUNTIME_DIR";

/// Forbidden shared system temp roots rejected fail-closed (`ADR-0014` / `security.md`).
const FORBIDDEN_TEMP_ROOTS: [&str; 2] = ["/tmp", "/private/tmp"];

static UMASK_LOCK: Mutex<()> = Mutex::new(());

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
/// `$OWO_RUNTIME_DIR/maker/control.sock` or `~/Library/Application Support/owo/maker/control.sock`.
pub fn default_control_socket_path() -> Result<PathBuf, IpcError> {
    default_control_socket_path_with_env(|key| std::env::var_os(key))
}

/// Resolves the default control socket path using an injectable environment lookup seam.
pub fn default_control_socket_path_with_env<F>(get_env: F) -> Result<PathBuf, IpcError>
where
    F: FnMut(&str) -> Option<OsString>,
{
    let path = runtime_maker_dir_with_env(get_env, "control.sock path")?.join("control.sock");
    validate_socket_path(&path)?;
    Ok(path)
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

/// Validates a Unix socket path against traversal (`..`), NUL/control bytes, and macOS `sun_path` cap.
pub fn validate_socket_path(path: &Path) -> Result<(), IpcError> {
    validate_path_hygiene(path, "socket path")?;
    let raw_bytes = path.as_os_str().as_bytes();
    if raw_bytes.len() > MAX_SUN_PATH_BYTES {
        return Err(IpcError::InvalidPath {
            path: path.display().to_string(),
            reason: format!(
                "socket path is {} bytes, exceeding macOS {MAX_SUN_PATH_BYTES}-byte sun_path limit",
                raw_bytes.len()
            ),
        });
    }
    Ok(())
}

/// Verifies that a private directory is non-symlink, owned by `geteuid()`, and mode `0700` (no group/world/special bits).
pub fn verify_private_dir(dir: &Path) -> Result<(), IpcError> {
    let meta = fs::symlink_metadata(dir).map_err(|source| IpcError::Io {
        path: dir.to_path_buf(),
        source,
    })?;
    if meta.file_type().is_symlink() {
        return Err(IpcError::SymlinkRefused(dir.to_path_buf()));
    }
    if !meta.is_dir() {
        return Err(IpcError::InvalidPath {
            path: dir.display().to_string(),
            reason: "expected a directory".into(),
        });
    }
    let expected_uid = current_euid();
    let uid = meta.uid();
    let mode = meta.mode() & 0o7777;
    if uid != expected_uid {
        return Err(IpcError::InsecurePermissions {
            path: dir.to_path_buf(),
            mode,
            uid,
            expected_uid,
            reason: "directory is not owned by the current effective user".into(),
        });
    }
    if mode & 0o7077 != 0 {
        return Err(IpcError::InsecurePermissions {
            path: dir.to_path_buf(),
            mode,
            uid,
            expected_uid,
            reason: "directory exposes group, world, or special permission bits (must be 0700)"
                .into(),
        });
    }
    Ok(())
}

/// Verifies an existing socket path via `lstat`: non-symlink, `S_IFSOCK`, owned by `geteuid()`, `0600`.
pub fn verify_socket_file(path: &Path) -> Result<(), IpcError> {
    validate_socket_path(path)?;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        verify_private_dir(parent)?;
    }

    let meta = fs::symlink_metadata(path).map_err(|source| IpcError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if meta.file_type().is_symlink() {
        return Err(IpcError::SymlinkRefused(path.to_path_buf()));
    }
    if !meta.file_type().is_socket() {
        return Err(IpcError::InvalidPath {
            path: path.display().to_string(),
            reason: "path exists and is not a Unix domain socket".into(),
        });
    }
    let expected_uid = current_euid();
    let uid = meta.uid();
    let mode = meta.mode() & 0o7777;
    if uid != expected_uid {
        return Err(IpcError::InsecurePermissions {
            path: path.to_path_buf(),
            mode,
            uid,
            expected_uid,
            reason: "socket is not owned by the current effective user".into(),
        });
    }
    if mode & 0o7177 != 0 {
        return Err(IpcError::InsecurePermissions {
            path: path.to_path_buf(),
            mode,
            uid,
            expected_uid,
            reason:
                "socket exposes execute, group, world, or special permission bits (must be 0600)"
                    .into(),
        });
    }
    Ok(())
}

/// Strict `0700`/`0600` macOS `AF_UNIX` server listener that authenticates every accepted peer.
pub struct UnixIpcListener {
    listener: UnixListener,
    path: PathBuf,
    dev: u64,
    ino: u64,
}

impl UnixIpcListener {
    /// Binds a `0600` `AF_UNIX` socket inside a verified `0700` non-symlink directory.
    ///
    /// Sets `umask(0o077)` around `bind()` and enforces `0600` permissions before returning.
    pub fn bind(path: &Path) -> Result<Self, IpcError> {
        validate_socket_path(path)?;
        let parent = path.parent().ok_or_else(|| IpcError::InvalidPath {
            path: path.display().to_string(),
            reason: "socket path has no parent directory".into(),
        })?;

        match fs::symlink_metadata(parent) {
            Ok(_) => verify_private_dir(parent)?,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                let _guard = UMASK_LOCK.lock().map_err(|_| IpcError::LockPoisoned)?;
                // SAFETY: `umask()` is serialized process-wide by `UMASK_LOCK` and restored immediately.
                let prev_mask = unsafe { libc::umask(0o077) };
                let created = DirBuilder::new().recursive(true).mode(0o700).create(parent);
                // SAFETY: restores the prior process umask while holding `UMASK_LOCK`.
                unsafe {
                    libc::umask(prev_mask);
                }
                created.map_err(|source| IpcError::Io {
                    path: parent.to_path_buf(),
                    source,
                })?;
                verify_private_dir(parent)?;
            }
            Err(source) => {
                return Err(IpcError::Io {
                    path: parent.to_path_buf(),
                    source,
                });
            }
        }

        match fs::symlink_metadata(path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(IpcError::SymlinkRefused(path.to_path_buf()));
                }
                if !meta.file_type().is_socket() {
                    return Err(IpcError::InvalidPath {
                        path: path.display().to_string(),
                        reason: "refusing to overwrite non-socket file".into(),
                    });
                }
                let expected_uid = current_euid();
                if meta.uid() != expected_uid {
                    return Err(IpcError::InsecurePermissions {
                        path: path.to_path_buf(),
                        mode: meta.mode() & 0o7777,
                        uid: meta.uid(),
                        expected_uid,
                        reason: "existing socket is not owned by the current effective user".into(),
                    });
                }
                match UnixStream::connect(path) {
                    Ok(_) => {
                        return Err(IpcError::InvalidPath {
                            path: path.display().to_string(),
                            reason: "socket is already in use by an active listener".into(),
                        });
                    }
                    Err(err)
                        if matches!(
                            err.kind(),
                            ErrorKind::ConnectionRefused | ErrorKind::NotFound
                        ) =>
                    {
                        fs::remove_file(path).map_err(|source| IpcError::Io {
                            path: path.to_path_buf(),
                            source,
                        })?;
                    }
                    Err(source) => {
                        return Err(IpcError::Io {
                            path: path.to_path_buf(),
                            source,
                        });
                    }
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(source) => {
                return Err(IpcError::Io {
                    path: path.to_path_buf(),
                    source,
                });
            }
        }

        let listener = {
            let _guard = UMASK_LOCK.lock().map_err(|_| IpcError::LockPoisoned)?;
            // SAFETY: `umask()` is serialized process-wide by `UMASK_LOCK` and restored immediately.
            let prev_mask = unsafe { libc::umask(0o077) };
            let bound = UnixListener::bind(path);
            // SAFETY: restores the prior process umask while holding `UMASK_LOCK`.
            unsafe {
                libc::umask(prev_mask);
            }
            bound.map_err(|source| IpcError::Io {
                path: path.to_path_buf(),
                source,
            })?
        };

        if let Err(err) = fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(|source| IpcError::Io {
                path: path.to_path_buf(),
                source,
            })
            .and_then(|()| verify_socket_file(path))
        {
            let _ = fs::remove_file(path);
            return Err(err);
        }

        let meta = fs::symlink_metadata(path).map_err(|source| IpcError::Io {
            path: path.to_path_buf(),
            source,
        })?;

        Ok(Self {
            listener,
            path: path.to_path_buf(),
            dev: meta.dev(),
            ino: meta.ino(),
        })
    }

    /// Returns the bound socket path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Accepts one connection and immediately verifies peer credentials (`getpeereid` + `LOCAL_PEERPID` + `LOCAL_PEERTOKEN`).
    pub fn accept_verified(&self) -> Result<(UnixStream, PeerCredentials), IpcError> {
        let (stream, _addr) = self.listener.accept().map_err(|source| IpcError::Io {
            path: self.path.clone(),
            source,
        })?;
        let creds = verify_peer(stream.as_raw_fd())?;
        Ok((stream, creds))
    }
}

impl Drop for UnixIpcListener {
    fn drop(&mut self) {
        if let Ok(meta) = fs::symlink_metadata(&self.path)
            && meta.file_type().is_socket()
            && meta.dev() == self.dev
            && meta.ino() == self.ino
        {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Connects to a verified `0600` `AF_UNIX` socket, applies timeouts, and authenticates the server peer.
pub fn connect_verified(
    path: &Path,
    timeout: Duration,
) -> Result<(UnixStream, PeerCredentials), IpcError> {
    verify_socket_file(path)?;
    let stream = UnixStream::connect(path).map_err(|source| IpcError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    let peer = verify_peer(stream.as_raw_fd())?;
    Ok((stream, peer))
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

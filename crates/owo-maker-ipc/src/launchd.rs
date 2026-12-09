//! macOS `launchd` socket activation (`launch_activate_socket`) and unified control-socket
//! listener wrapper (`SelfBound` vs `Adopted`).

use std::ffi::CString;
use std::io::ErrorKind;
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;

use crate::error::IpcError;
use crate::peer::{PeerCredentials, verify_peer};
use crate::transport::{UnixIpcListener, verify_private_dir, verify_socket_file};

/// Canonical `launchd` socket key declared in `packaging/launchd/dev.constdecimalserrno.owo-maker.plist`.
pub const LAUNCHD_CONTROL_SOCKET_NAME: &str = "OwoMakerControlSocket";

// `launch_activate_socket` is exported by `/usr/lib/libSystem.B.dylib` (Zone B1 allowlisted).
unsafe extern "C" {
    fn launch_activate_socket(
        name: *const libc::c_char,
        fds: *mut *mut libc::c_int,
        cnt: *mut usize,
    ) -> libc::c_int;
}

/// Control-plane `AF_UNIX` listener supporting both self-bound `0600` sockets and `launchd`-adopted
/// descriptors. Adopted descriptors NEVER unlink the filesystem socket on drop or `update.drain`.
pub enum ControlSocketListener {
    /// Self-bound `0600` socket owned by this process (`owns_socket_file = true`).
    SelfBound(UnixIpcListener),
    /// Inherited `launchd` (or externally bound) socket (`owns_socket_file = false`).
    Adopted(UnixListener),
}

impl ControlSocketListener {
    /// Binds a new `0600` self-bound `control.sock` and enables non-blocking mode for `wait_ready`.
    pub fn bind_self_bound(path: &Path) -> Result<Self, IpcError> {
        let listener = UnixIpcListener::bind(path)?;
        listener.set_nonblocking(true)?;
        Ok(Self::SelfBound(listener))
    }

    /// Adopts the pre-bound `launchd` socket descriptor named `socket_name` via
    /// `launch_activate_socket(3)`, enforcing `cnt == 1`, `O_NONBLOCK`, and `FD_CLOEXEC`.
    pub fn adopt_launchd(socket_name: &str) -> Result<Self, IpcError> {
        if socket_name.is_empty() {
            return Err(IpcError::Protocol(
                "launchd socket name must not be empty".to_owned(),
            ));
        }
        let c_name = CString::new(socket_name).map_err(|_| {
            IpcError::Protocol("launchd socket name contains interior NUL byte".to_owned())
        })?;

        let mut fds_ptr: *mut libc::c_int = std::ptr::null_mut();
        let mut cnt: usize = 0;

        // SAFETY: `c_name` is a valid NUL-terminated C string; `fds_ptr` and `cnt` are valid
        // writable out-parameters per `launch_activate_socket(3)`.
        let rc = unsafe { launch_activate_socket(c_name.as_ptr(), &mut fds_ptr, &mut cnt) };
        if rc != 0 {
            return Err(IpcError::StreamIo(std::io::Error::new(
                std::io::Error::from_raw_os_error(rc).kind(),
                format!(
                    "launch_activate_socket('{socket_name}') failed with errno {rc}: {}",
                    std::io::Error::from_raw_os_error(rc)
                ),
            )));
        }

        let Some(fds_nonnull) = std::ptr::NonNull::new(fds_ptr) else {
            return Err(IpcError::Protocol(format!(
                "launch_activate_socket('{socket_name}') succeeded with null fd array (cnt={cnt})"
            )));
        };

        // SAFETY: `launch_activate_socket` returned 0 with a non-null `malloc`-allocated array of
        // `cnt` `c_int` descriptors. Copy them out into a `Vec` and free the buffer immediately.
        let fds: Vec<libc::c_int> = unsafe {
            let slice = std::slice::from_raw_parts(fds_nonnull.as_ptr(), cnt);
            let copied = slice.to_vec();
            libc::free(fds_nonnull.as_ptr().cast::<libc::c_void>());
            copied
        };

        if fds.len() != 1 {
            // SAFETY: Every non-negative descriptor in `fds` was handed to us by `launch_activate_socket`.
            unsafe {
                for &fd in &fds {
                    if fd >= 0 {
                        libc::close(fd);
                    }
                }
            }
            return Err(IpcError::Protocol(format!(
                "launch_activate_socket('{socket_name}') expected exactly 1 fd, got {}",
                fds.len()
            )));
        }

        let raw_fd = fds[0];

        if raw_fd < 0 {
            return Err(IpcError::Protocol(format!(
                "launch_activate_socket('{socket_name}') returned negative fd {raw_fd}"
            )));
        }

        // SAFETY: `raw_fd` is a valid, newly adopted listening AF_UNIX socket descriptor owned by us.
        // Wrap immediately in `UnixListener` before any fallible checks so `raw_fd` cannot leak on error.
        let listener = unsafe { UnixListener::from_raw_fd(raw_fd) };
        if let Ok(addr) = listener.local_addr()
            && let Some(sock_path) = addr.as_pathname()
        {
            if let Some(parent) = sock_path.parent()
                && !parent.as_os_str().is_empty()
            {
                verify_private_dir(parent)?;
            }
            verify_socket_file(sock_path)?;
        }
        Self::from_adopted_listener(listener)
    }

    /// Wraps an already-bound `UnixListener` as a non-owning (`owns_socket_file = false`) listener,
    /// setting `O_NONBLOCK` and `FD_CLOEXEC`. Used both by [`Self::adopt_launchd`] and tests.
    pub fn from_adopted_listener(listener: UnixListener) -> Result<Self, IpcError> {
        set_cloexec(listener.as_raw_fd())?;
        listener.set_nonblocking(true)?;
        Ok(Self::Adopted(listener))
    }

    /// Returns `true` when this listener created and owns the filesystem socket entry.
    #[must_use]
    pub const fn owns_socket_file(&self) -> bool {
        matches!(self, Self::SelfBound(_))
    }

    /// Returns the filesystem socket path when self-bound, or `None` when adopted.
    #[must_use]
    pub fn path(&self) -> Option<&Path> {
        match self {
            Self::SelfBound(inner) => Some(inner.path()),
            Self::Adopted(_) => None,
        }
    }

    /// Returns the underlying raw file descriptor for `owo_ctl::wait_ready` (`kqueue`).
    #[must_use]
    pub fn as_raw_fd(&self) -> RawFd {
        match self {
            Self::SelfBound(inner) => inner.as_raw_fd(),
            Self::Adopted(inner) => inner.as_raw_fd(),
        }
    }

    /// Accepts one connection, restores blocking mode (`accept()` inherits `O_NONBLOCK` on macOS),
    /// sets `SO_NOSIGPIPE`, and verifies peer credentials fail-closed.
    pub fn accept_verified(&self) -> Result<(UnixStream, PeerCredentials), IpcError> {
        let (stream, peer) = match self {
            Self::SelfBound(inner) => inner.accept_verified()?,
            Self::Adopted(inner) => {
                let (stream, _addr) = inner.accept()?;
                owo_ctl::set_nosigpipe(stream.as_raw_fd())?;
                let peer = verify_peer(stream.as_raw_fd())?;
                (stream, peer)
            }
        };
        stream.set_nonblocking(false)?;
        Ok((stream, peer))
    }

    /// Non-blocking accept returning `Ok(None)` on `WouldBlock`.
    pub fn try_accept_verified(&self) -> Result<Option<(UnixStream, PeerCredentials)>, IpcError> {
        match self.accept_verified() {
            Ok(pair) => Ok(Some(pair)),
            Err(IpcError::StreamIo(err)) if err.kind() == ErrorKind::WouldBlock => Ok(None),
            Err(err) => Err(err),
        }
    }
}

fn set_cloexec(fd: RawFd) -> Result<(), IpcError> {
    // SAFETY: `fcntl(F_GETFD)` / `fcntl(F_SETFD)` on an open descriptor sets `FD_CLOEXEC`.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 {
        return Err(IpcError::StreamIo(std::io::Error::last_os_error()));
    }
    // SAFETY: `fd` is a valid open descriptor and `flags | FD_CLOEXEC` is a valid flag mask.
    let rc = unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) };
    if rc < 0 {
        return Err(IpcError::StreamIo(std::io::Error::last_os_error()));
    }
    Ok(())
}

//! macOS `AF_UNIX` peer credential verification (`getpeereid()` + `LOCAL_PEERPID` + `LOCAL_PEERTOKEN`).

use std::os::fd::RawFd;

use crate::error::IpcError;

/// macOS `<sys/un.h>` `SOL_LOCAL` option for peer process ID.
const LOCAL_PEERPID: libc::c_int = 0x002;
/// macOS `<sys/un.h>` `SOL_LOCAL` option for peer `audit_token_t` (`[u32; 8]`).
const LOCAL_PEERTOKEN: libc::c_int = 0x006;
/// Index of effective UID (`euid`) inside Darwin `audit_token_t.val[8]`.
const AUDIT_TOKEN_EUID_INDEX: usize = 1;
/// Index of process ID (`pid`) inside Darwin `audit_token_t.val[8]`.
const AUDIT_TOKEN_PID_INDEX: usize = 5;

/// Verified peer credentials extracted from a connected macOS `AF_UNIX` stream socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerCredentials {
    /// Verified peer effective UID (guaranteed equal to `geteuid()`).
    pub uid: u32,
    /// Peer effective GID from `getpeereid()`.
    pub gid: u32,
    /// Peer process ID from `LOCAL_PEERPID`, when available.
    pub pid: Option<i32>,
    /// Verified macOS `audit_token_t` (`[u32; 8]`, 32 bytes) from `LOCAL_PEERTOKEN`.
    pub audit_token: [u32; 8],
}

/// Returns the current process effective UID.
pub(crate) fn current_euid() -> u32 {
    // SAFETY: `geteuid()` is thread-safe and infallible on POSIX/macOS.
    unsafe { libc::geteuid() }
}

/// Verifies peer credentials on a connected macOS `AF_UNIX` socket against the current `geteuid()`:
/// 1. Calls `getpeereid()` and requires `peer_uid == geteuid()` (fail-closed).
/// 2. Queries `LOCAL_PEERPID` via `getsockopt(SOL_LOCAL, LOCAL_PEERPID)`.
/// 3. Queries `LOCAL_PEERTOKEN` (`audit_token_t`) via `getsockopt(SOL_LOCAL, LOCAL_PEERTOKEN)` and
///    requires a full 32-byte token whose effective UID matches `geteuid()`.
pub fn verify_peer(fd: RawFd) -> Result<PeerCredentials, IpcError> {
    verify_peer_with_expected_uid(fd, current_euid())
}

/// Verifies peer credentials on `fd` against an explicit `expected_uid` (test seam for UID-mismatch checks).
pub fn verify_peer_with_expected_uid(
    fd: RawFd,
    expected_uid: u32,
) -> Result<PeerCredentials, IpcError> {
    let mut peer_uid: libc::uid_t = 0;
    let mut peer_gid: libc::gid_t = 0;

    // SAFETY: `peer_uid` and `peer_gid` are valid stack pointers; `fd` is passed to `getpeereid`.
    let rc = unsafe { libc::getpeereid(fd, &mut peer_uid, &mut peer_gid) };
    if rc != 0 {
        return Err(IpcError::PeerVerification(format!(
            "getpeereid() failed: {}",
            std::io::Error::last_os_error()
        )));
    }

    if peer_uid != expected_uid {
        return Err(IpcError::PeerUidMismatch {
            peer_uid,
            expected_uid,
        });
    }

    let mut pid_val: libc::pid_t = 0;
    let mut pid_len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
    // SAFETY: `pid_val` and `pid_len` are valid stack pointers matching `sizeof(pid_t)`.
    let pid_rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_LOCAL,
            LOCAL_PEERPID,
            (&mut pid_val as *mut libc::pid_t).cast::<libc::c_void>(),
            &mut pid_len,
        )
    };
    let pid =
        if pid_rc == 0 && pid_len as usize == std::mem::size_of::<libc::pid_t>() && pid_val > 0 {
            Some(pid_val)
        } else {
            None
        };

    let mut token_val: [u32; 8] = [0u32; 8];
    let mut token_len = std::mem::size_of::<[u32; 8]>() as libc::socklen_t;
    // SAFETY: `token_val` matches Darwin `audit_token_t` (`unsigned int val[8]`, 32 bytes).
    let token_rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_LOCAL,
            LOCAL_PEERTOKEN,
            token_val.as_mut_ptr().cast::<libc::c_void>(),
            &mut token_len,
        )
    };
    if token_rc != 0 || token_len as usize != std::mem::size_of::<[u32; 8]>() {
        return Err(IpcError::PeerTokenMissing(format!(
            "getsockopt(LOCAL_PEERTOKEN) failed (rc={token_rc}, len={token_len}): {}",
            std::io::Error::last_os_error()
        )));
    }

    let token_euid = token_val[AUDIT_TOKEN_EUID_INDEX];
    if token_euid != expected_uid {
        return Err(IpcError::PeerUidMismatch {
            peer_uid: token_euid,
            expected_uid,
        });
    }
    if let Some(peer_pid) = pid
        && token_val[AUDIT_TOKEN_PID_INDEX] != peer_pid as u32
    {
        return Err(IpcError::PeerTokenMissing(format!(
            "LOCAL_PEERTOKEN pid {} does not match LOCAL_PEERPID {peer_pid}",
            token_val[AUDIT_TOKEN_PID_INDEX]
        )));
    }

    Ok(PeerCredentials {
        uid: peer_uid,
        gid: peer_gid,
        pid,
        audit_token: token_val,
    })
}

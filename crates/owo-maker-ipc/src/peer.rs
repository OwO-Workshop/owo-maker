//! macOS `AF_UNIX` peer credential verification backed by `.owo-spec/crates/owo-ctl`
//! (`getpeereid`, `LOCAL_PEERPID`, `LOCAL_PEERTOKEN`, `libbsm`, and offline `Security.framework`).

use std::os::fd::RawFd;

pub use owo_ctl::{AuditToken, INVALID_AUDIT_TOKEN, PeerCodeSigningIdentity};

use crate::error::IpcError;

/// Verified peer credentials extracted from a connected macOS `AF_UNIX` stream socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerCredentials {
    /// Verified peer effective UID (guaranteed equal to `geteuid()`).
    pub uid: u32,
    /// Peer effective GID from `getpeereid()`.
    pub gid: u32,
    /// Peer process ID from `LOCAL_PEERPID`, when available.
    pub pid: Option<i32>,
    /// Verified process `pidversion` decoded via `libbsm`.
    pub pidversion: i32,
    /// Verified macOS `audit_token_t` (`[u32; 8]`, 32 bytes) from `LOCAL_PEERTOKEN`.
    pub audit_token: AuditToken,
    /// Offline `Security.framework` code-signing identity verified with `kSecCSNoNetworkAccess`.
    pub code_signing: Option<PeerCodeSigningIdentity>,
}

impl From<owo_ctl::VerifiedPeer> for PeerCredentials {
    fn from(peer: owo_ctl::VerifiedPeer) -> Self {
        Self {
            uid: peer.euid,
            gid: peer.egid,
            pid: (peer.pid > 0).then_some(peer.pid),
            pidversion: peer.pidversion,
            audit_token: peer.audit_token,
            code_signing: peer.code_signing,
        }
    }
}

/// Returns the current process effective UID.
pub(crate) fn current_euid() -> u32 {
    // SAFETY: `geteuid()` is thread-safe and infallible on POSIX/macOS.
    unsafe { libc::geteuid() }
}

/// Returns the default fail-closed `owo-ctl` peer authentication policy for `owo-maker`
/// (mandatory `getpeereid`, `LOCAL_PEERPID`, `LOCAL_PEERTOKEN`, `libbsm`, and offline
/// `Security.framework` code-signature verification).
#[must_use]
pub(crate) fn default_peer_auth_policy() -> owo_ctl::PeerAuthPolicy {
    owo_ctl::PeerAuthPolicy {
        verify_code_signing: true,
        ..owo_ctl::PeerAuthPolicy::default()
    }
}

/// Validates a raw 32-byte `audit_token_t`, rejecting all-zero and `INVALID_AUDIT_TOKEN`
/// (`[u32::MAX; 8]`) tokens and cross-checking `euid`, `egid`, and `pid`.
pub fn validate_audit_token_fields(
    audit_token: &AuditToken,
    expected_euid: u32,
    expected_egid: Option<u32>,
    expected_pid: Option<i32>,
) -> Result<(), IpcError> {
    owo_ctl::validate_audit_token_fields(audit_token, expected_euid, expected_egid, expected_pid)
        .map_err(IpcError::from)
}

/// Verifies peer credentials on a connected macOS `AF_UNIX` socket against `geteuid()` using
/// `owo-ctl` (`getpeereid`, `LOCAL_PEERPID`, `LOCAL_PEERTOKEN`, `libbsm`, and offline
/// `Security.framework` code signing).
pub fn verify_peer(fd: RawFd) -> Result<PeerCredentials, IpcError> {
    let verified = owo_ctl::verify_peer_with_policy(fd, &default_peer_auth_policy())?;
    Ok(PeerCredentials::from(verified))
}

/// Verifies peer credentials on `fd` against an explicit `expected_uid` (test seam for UID-mismatch checks).
pub fn verify_peer_with_expected_uid(
    fd: RawFd,
    expected_uid: u32,
) -> Result<PeerCredentials, IpcError> {
    let verified = owo_ctl::verify_peer_with_policy(fd, &default_peer_auth_policy())?;
    validate_audit_token_fields(
        &verified.audit_token,
        expected_uid,
        Some(verified.egid),
        Some(verified.pid),
    )?;
    if verified.euid != expected_uid {
        return Err(IpcError::PeerUidMismatch {
            peer_uid: verified.euid,
            expected_uid,
        });
    }
    Ok(PeerCredentials::from(verified))
}

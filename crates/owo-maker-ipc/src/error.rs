//! Error types for OwO Maker Service RPC v1 IPC, policy evaluation, and approval staging.

use std::path::PathBuf;

use thiserror::Error;

/// Errors returned by `owo-maker-ipc` transport, peer verification, framing, RPC, and approvals.
#[derive(Debug, Error)]
pub enum IpcError {
    /// Filesystem or socket I/O error with associated path context.
    #[error("IPC I/O error at {path}: {source}")]
    Io {
        /// Path associated with the failing I/O call.
        path: PathBuf,
        /// Underlying OS I/O error.
        #[source]
        source: std::io::Error,
    },

    /// Stream I/O error without an associated path.
    #[error("IPC stream I/O error: {0}")]
    StreamIo(#[from] std::io::Error),

    /// Rejected socket or storage path.
    #[error("invalid IPC path '{path}': {reason}")]
    InvalidPath {
        /// Rejected path string.
        path: String,
        /// Explanation of why the path failed validation.
        reason: String,
    },

    /// Refused symlink at a private directory, socket, or state file.
    #[error("refusing symlink at sensitive path '{0}'")]
    SymlinkRefused(PathBuf),

    /// Private directory or file failed ownership or POSIX permission checks.
    #[error(
        "insecure permissions on '{path}' (mode {mode:#o}, uid {uid}, expected uid {expected_uid}): {reason}"
    )]
    InsecurePermissions {
        /// Path failing the permission check.
        path: PathBuf,
        /// Observed POSIX mode bits (`mode & 0o7777`).
        mode: u32,
        /// Observed owner UID.
        uid: u32,
        /// Expected effective UID.
        expected_uid: u32,
        /// Plain-English explanation.
        reason: String,
    },

    /// Peer credential lookup failed.
    #[error("peer verification failed: {0}")]
    PeerVerification(String),

    /// Connected peer effective UID did not match this process's `geteuid()`.
    #[error("peer UID mismatch: peer uid {peer_uid} != expected uid {expected_uid}")]
    PeerUidMismatch {
        /// Effective UID reported by `getpeereid()`.
        peer_uid: u32,
        /// Current process effective UID from `geteuid()`.
        expected_uid: u32,
    },

    /// Connected peer did not supply a valid macOS `LOCAL_PEERTOKEN` audit token.
    #[error("peer LOCAL_PEERTOKEN verification failed: {0}")]
    PeerTokenMissing(String),

    /// NDJSON frame exceeded `MAX_FRAME_BYTES`.
    #[error("IPC frame exceeds maximum size of {max_bytes} bytes")]
    FrameTooLarge {
        /// Configured hard byte cap.
        max_bytes: usize,
    },

    /// Malformed or unexpected Service RPC v1 protocol message.
    #[error("IPC protocol error: {0}")]
    Protocol(String),

    /// JSON-RPC error response returned by a remote Service RPC v1 endpoint.
    #[error("RPC error {code}: {message}")]
    Rpc {
        /// JSON-RPC error code.
        code: i32,
        /// Error message returned by the server.
        message: String,
    },

    /// JSON serialization or deserialization error.
    #[error("IPC JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// Internal mutex was poisoned by a panic in another thread.
    #[error("internal IPC lock poisoned")]
    LockPoisoned,

    /// Micro-Approval Card staging or resolution error.
    #[error("approval error: {0}")]
    Approval(String),
}

impl From<owo_ctl::CtlError> for IpcError {
    fn from(err: owo_ctl::CtlError) -> Self {
        match err {
            owo_ctl::CtlError::InvalidPath { path, reason } => Self::InvalidPath { path, reason },
            owo_ctl::CtlError::SymlinkRefused(path) => Self::SymlinkRefused(path),
            owo_ctl::CtlError::InsecurePermissions {
                path,
                mode,
                uid,
                expected_uid,
                reason,
            } => Self::InsecurePermissions {
                path,
                mode,
                uid,
                expected_uid,
                reason,
            },
            owo_ctl::CtlError::PeerUidMismatch {
                peer_uid,
                expected_uid,
            } => Self::PeerUidMismatch {
                peer_uid,
                expected_uid,
            },
            owo_ctl::CtlError::PeerAuth(msg) | owo_ctl::CtlError::PtyAncestryDenied(msg) => {
                Self::PeerVerification(msg)
            }
            owo_ctl::CtlError::FrameTooLarge { max, .. } => Self::FrameTooLarge { max_bytes: max },
            owo_ctl::CtlError::LockPoisoned => Self::LockPoisoned,
            owo_ctl::CtlError::Io { context, source } => Self::StreamIo(std::io::Error::new(
                source.kind(),
                format!("{context}: {source}"),
            )),
            other => Self::Protocol(other.to_string()),
        }
    }
}

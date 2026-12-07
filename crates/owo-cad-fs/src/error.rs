//! Typed domain error definitions for `owo-cad-fs`.

use std::path::PathBuf;

use thiserror::Error;

/// Convenience result alias returning [`CadFsError`].
pub type CadFsResult<T> = Result<T, CadFsError>;

/// Fail-closed error variants returned by filesystem staging and subprocess isolation helpers.
#[derive(Debug, Error)]
pub enum CadFsError {
    /// Path failed lexical or structural safety checks (empty, relative where forbidden,
    /// `..` traversal, NUL, or control characters).
    #[error("unsafe path: {reason}")]
    UnsafePath {
        /// Plain-English explanation of which safety rule was violated.
        reason: String,
    },

    /// Candidate staging root points inside a forbidden shared system temp directory
    /// (`/tmp` or `/private/tmp`).
    #[error("forbidden temp root `{}`: {reason}", path.display())]
    ForbiddenTempRoot {
        /// Rejected candidate path.
        path: PathBuf,
        /// Explanation of why the temp root is disallowed.
        reason: &'static str,
    },

    /// Encountered a symbolic link where a real directory or regular file is required.
    #[error("symlink rejected at `{}`", path.display())]
    SymlinkRejected {
        /// Path at which the symlink was detected.
        path: PathBuf,
    },

    /// Canonicalized target path escaped its confined root directory.
    #[error("path `{}` escapes root `{}`", path.display(), root.display())]
    PathEscapesRoot {
        /// Canonicalized path that fell outside `root`.
        path: PathBuf,
        /// Canonicalized boundary root directory.
        root: PathBuf,
    },

    /// Existing file or directory has unsafe POSIX permissions or is owned by another UID.
    #[error("insecure permissions {mode:#06o} or foreign owner on `{}`", path.display())]
    InsecurePermissions {
        /// Path whose metadata failed permission or ownership checks.
        path: PathBuf,
        /// Observed POSIX 12-bit permission mode.
        mode: u32,
    },

    /// File size or bytes read exceeded the caller's explicit upper bound.
    #[error("payload size {actual_bytes} bytes exceeds limit of {max_bytes} bytes")]
    PayloadTooLarge {
        /// Observed size or byte count that tripped the cap.
        actual_bytes: u64,
        /// Maximum permitted byte count.
        max_bytes: u64,
    },

    /// Operating-system CSPRNG failed while generating a random staging token.
    #[error("CSPRNG failure: {reason}")]
    RandomFailed {
        /// Failure detail returned by `getrandom`.
        reason: String,
    },

    /// Subprocess specification failed pre-flight validation before spawning.
    #[error("invalid subprocess specification: {reason}")]
    InvalidCommand {
        /// Plain-English explanation of the invalid field.
        reason: String,
    },

    /// Subprocess exceeded its configured wall-clock timeout and its process group was terminated.
    #[error("process `{}` timed out after {timeout_ms} ms", program.display())]
    ProcessTimedOut {
        /// Program path that timed out.
        program: PathBuf,
        /// Configured timeout budget in milliseconds.
        timeout_ms: u64,
    },

    /// Subprocess output stream exceeded its configured byte ceiling.
    #[error("process {stream} exceeded maximum capture limit of {max_bytes} bytes")]
    OutputExceededLimit {
        /// Name of the stream (`"stdout"` or `"stderr"`).
        stream: &'static str,
        /// Configured byte ceiling for that stream.
        max_bytes: usize,
    },

    /// Underlying OS I/O error annotated with the failing operation context.
    #[error("I/O error during {context}: {source}")]
    Io {
        /// Short operation label describing what failed.
        context: &'static str,
        /// Underlying OS error.
        #[source]
        source: std::io::Error,
    },
}

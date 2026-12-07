//! Typed fail-closed error definitions for `owo-maker-config`.

use std::path::PathBuf;

use owo_cad_fs::CadFsError;
use thiserror::Error;

/// Convenience result alias returning [`MakerConfigError`].
pub type MakerConfigResult<T> = Result<T, MakerConfigError>;

/// Fail-closed error variants returned when loading, validating, or saving `maker.toml`.
#[derive(Debug, Error)]
pub enum MakerConfigError {
    /// Target `maker.toml` file (or its parent directory) does not exist.
    #[error("maker config not found at `{}`", path.display())]
    NotFound {
        /// Path that was not found.
        path: PathBuf,
    },

    /// Config file size exceeded [`crate::MAX_CONFIG_TOML_BYTES`].
    #[error("maker config size {actual_bytes} bytes exceeds limit of {max_bytes} bytes")]
    PayloadTooLarge {
        /// Observed size or byte count.
        actual_bytes: u64,
        /// Maximum permitted byte count.
        max_bytes: u64,
    },

    /// Config document was not valid UTF-8 or failed TOML deserialization (including unknown fields
    /// or missing required `schema_version`).
    #[error("failed to parse maker config: {message}")]
    Parse {
        /// Parser error message.
        message: String,
    },

    /// Config violated a schema or `ADR-0014` invariant.
    #[error("invalid maker config field `{field}`: {reason}")]
    Validation {
        /// Dotted schema field name.
        field: &'static str,
        /// Plain-English explanation of the violated invariant.
        reason: String,
    },

    /// Config or socket path failed lexical or structural safety checks.
    #[error("unsafe path: {reason}")]
    UnsafePath {
        /// Plain-English explanation of which safety rule was violated.
        reason: String,
    },

    /// Encountered a symbolic link where a real directory or regular file is required.
    #[error("symlink rejected at `{}`", path.display())]
    SymlinkRejected {
        /// Path at which the symlink was detected.
        path: PathBuf,
    },

    /// Existing config directory or file has unsafe POSIX permissions or is owned by another UID.
    #[error("insecure permissions {mode:#06o} or foreign owner on `{}`", path.display())]
    InsecurePermissions {
        /// Path whose metadata failed permission or ownership checks.
        path: PathBuf,
        /// Observed POSIX 12-bit permission mode.
        mode: u32,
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

impl From<CadFsError> for MakerConfigError {
    fn from(err: CadFsError) -> Self {
        match err {
            CadFsError::UnsafePath { reason } => Self::UnsafePath { reason },
            CadFsError::ForbiddenTempRoot { path, reason } => Self::UnsafePath {
                reason: format!("forbidden temp root `{}`: {reason}", path.display()),
            },
            CadFsError::SymlinkRejected { path } => Self::SymlinkRejected { path },
            CadFsError::PathEscapesRoot { path, root } => Self::UnsafePath {
                reason: format!(
                    "path `{}` escapes root `{}`",
                    path.display(),
                    root.display()
                ),
            },
            CadFsError::InsecurePermissions { path, mode } => {
                Self::InsecurePermissions { path, mode }
            }
            CadFsError::PayloadTooLarge {
                actual_bytes,
                max_bytes,
            } => Self::PayloadTooLarge {
                actual_bytes,
                max_bytes,
            },
            CadFsError::RandomFailed { reason } => Self::Io {
                context: "generate temporary file entropy",
                source: std::io::Error::other(reason),
            },
            CadFsError::Io { context, source } => Self::Io { context, source },
            other => Self::UnsafePath {
                reason: other.to_string(),
            },
        }
    }
}

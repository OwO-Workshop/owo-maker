//! Fail-closed atomic staging, path hygiene, and isolated subprocess primitives for OwO CAD MCP.

#[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
compile_error!("owo-cad-fs only supports Apple Silicon macOS (aarch64-apple-darwin)");

mod error;
mod process;
pub mod sha256;
mod staging;

pub use error::{CadFsError, CadFsResult};
pub use process::{
    DEFAULT_KILL_GRACE_PERIOD, DEFAULT_MAX_OUTPUT_BYTES, ProcessOutput, ProcessSpec,
    run_isolated_process,
};
pub use sha256::{Sha256Hasher, encode_hex_lower, sha256_bytes, sha256_hex};
pub use staging::{
    ENV_OWO_CAD_TMPDIR, ENV_OWO_TMP_DIR, ENV_RUNNER_TEMP, FileLockGuard, PRIVATE_DIR_MODE,
    PRIVATE_FILE_MODE, StagedPrivateFile, StagedTempDir, WORKSPACE_FALLBACK_TMP_DIR,
    atomic_write_private, current_euid, ensure_private_dir, open_file_nofollow,
    read_bounded_private, resolve_staging_root, resolve_staging_root_with_env,
    validate_safe_subpath,
};

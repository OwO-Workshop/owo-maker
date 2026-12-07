//! Fail-closed POSIX filesystem I/O for `~/.config/owo/maker.toml`.

use std::ffi::{CString, OsStr};
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Component, Path, PathBuf};

use owo_cad_fs::atomic_write_private;

use crate::error::{MakerConfigError, MakerConfigResult};
use crate::{MAX_CONFIG_TOML_BYTES, MakerConfig, default_config_path};

/// Full 12-bit POSIX permission mask (`setuid`/`setgid`/`sticky` + `rwx` for user/group/other).
const POSIX_MODE_MASK: u32 = 0o7777;
/// Forbidden bits on the config directory: any group, other, or special mode bits (`0o7077`).
const FORBIDDEN_CONFIG_DIR_BITS: u32 = 0o7077;
/// Forbidden bits on `maker.toml`: any execute, group, other, or special mode bits (`0o7177`).
const FORBIDDEN_CONFIG_FILE_BITS: u32 = 0o7177;
/// Initial pre-allocation ceiling (64 KiB) for bounded reads.
const INITIAL_READ_CAPACITY_CAP: usize = 64 * 1024;

/// Loads and validates `maker.toml` from the default location (`$OWO_CONFIG_DIR/maker.toml` or
/// `~/.config/owo/maker.toml`).
pub fn load_default() -> MakerConfigResult<MakerConfig> {
    let path = default_config_path()?;
    load_from_path(&path)
}

/// Loads and validates `maker.toml` from `path` with strict `0700` dir / `0600` file permission
/// enforcement, `O_NOFOLLOW` symlink rejection on both parent and file, and bounded reading.
pub fn load_from_path(path: &Path) -> MakerConfigResult<MakerConfig> {
    let (parent_dir, file_name) = split_config_path(path)?;

    let dir_fd = open_config_dir_nofollow(parent_dir, path)?;
    verify_config_dir_fd(parent_dir, &dir_fd)?;

    let file = open_config_file_via_openat(&dir_fd, file_name, path)?;
    let bytes = read_verified_config_file(file, path)?;

    let raw = String::from_utf8(bytes).map_err(|err| MakerConfigError::Parse {
        message: format!("maker.toml is not valid UTF-8: {err}"),
    })?;
    MakerConfig::from_toml(&raw)
}

/// Validates, serializes, and atomically writes `config` to the default location
/// (`$OWO_CONFIG_DIR/maker.toml` or `~/.config/owo/maker.toml`) with `0700` dir / `0600` file
/// permissions and `O_NOFOLLOW` symlink rejection.
pub fn save_default(config: &MakerConfig) -> MakerConfigResult<PathBuf> {
    let path = default_config_path()?;
    save_to_path(&path, config)
}

/// Validates, serializes, and atomically writes `config` to `path` via a same-filesystem `0600`
/// temporary file, `sync_all()`, and `rename(2)` inside a `0700` directory.
pub fn save_to_path(path: &Path, config: &MakerConfig) -> MakerConfigResult<PathBuf> {
    let rendered = config.to_toml()?;
    let (parent_dir, file_name) = split_config_path(path)?;
    let committed = atomic_write_private(parent_dir, file_name, rendered.as_bytes())?;
    Ok(committed)
}

/// Validates `path` lexically and splits it into `(parent_dir, file_name)`.
fn split_config_path(path: &Path) -> MakerConfigResult<(&Path, &OsStr)> {
    let raw = path.as_os_str().as_encoded_bytes();
    if raw.is_empty() {
        return Err(MakerConfigError::UnsafePath {
            reason: "config path must not be empty".to_owned(),
        });
    }
    if raw.iter().any(|&b| b.is_ascii_control()) {
        return Err(MakerConfigError::UnsafePath {
            reason: "config path must not contain NUL or ASCII control bytes".to_owned(),
        });
    }
    if let Some(utf8) = path.to_str()
        && utf8.chars().any(char::is_control)
    {
        return Err(MakerConfigError::UnsafePath {
            reason: "config path must not contain Unicode control characters".to_owned(),
        });
    }
    if raw.ends_with(b"/") {
        return Err(MakerConfigError::UnsafePath {
            reason: "config path must name a file, not a trailing-slash directory".to_owned(),
        });
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(MakerConfigError::UnsafePath {
            reason: "config path must not contain `..` traversal components".to_owned(),
        });
    }

    let file_name = path
        .file_name()
        .ok_or_else(|| MakerConfigError::UnsafePath {
            reason: "config path must include a filename".to_owned(),
        })?;
    let parent_dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| MakerConfigError::UnsafePath {
            reason: "config path must include a parent directory".to_owned(),
        })?;

    Ok((parent_dir, file_name))
}

/// Opens `dir` with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`.
fn open_config_dir_nofollow(dir: &Path, full_path: &Path) -> MakerConfigResult<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(dir)
        .map_err(|source| map_open_error(dir, full_path, source, "open config directory"))
}

/// Verifies that the open config directory fd is a real directory owned by the current EUID with
/// strict `0700` permissions (no group, other, or special mode bits).
fn verify_config_dir_fd(dir: &Path, dir_file: &File) -> MakerConfigResult<()> {
    let meta = dir_file.metadata().map_err(|source| MakerConfigError::Io {
        context: "fstat config directory",
        source,
    })?;
    if !meta.is_dir() {
        return Err(MakerConfigError::UnsafePath {
            reason: format!("expected directory at `{}`", dir.display()),
        });
    }
    let mode = meta.permissions().mode() & POSIX_MODE_MASK;
    if meta.uid() != current_euid() || (mode & FORBIDDEN_CONFIG_DIR_BITS) != 0 {
        return Err(MakerConfigError::InsecurePermissions {
            path: dir.to_path_buf(),
            mode,
        });
    }
    Ok(())
}

/// Opens `file_name` inside the already-verified `dir_fd` with `O_RDONLY | O_NOFOLLOW |
/// O_NONBLOCK | O_CLOEXEC` to eliminate parent-directory TOCTOU races and block on FIFOs.
fn open_config_file_via_openat(
    dir_fd: &File,
    file_name: &OsStr,
    full_path: &Path,
) -> MakerConfigResult<File> {
    let c_name = CString::new(file_name.as_bytes()).map_err(|_| MakerConfigError::UnsafePath {
        reason: "config filename must not contain NUL bytes".to_owned(),
    })?;

    // SAFETY: `dir_fd.as_raw_fd()` is a live open directory descriptor owned by `dir_fd`, and
    // `c_name.as_ptr()` is a valid NUL-terminated single filename. `O_NONBLOCK` prevents blocking
    // if the leaf is a FIFO before `fstat` rejects it.
    let raw_fd = unsafe {
        libc::openat(
            dir_fd.as_raw_fd(),
            c_name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if raw_fd < 0 {
        return Err(map_open_error(
            full_path,
            full_path,
            std::io::Error::last_os_error(),
            "open config file with O_NOFOLLOW",
        ));
    }

    // SAFETY: `raw_fd >= 0` is a freshly opened owned descriptor returned by `openat(2)`.
    let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    Ok(File::from(owned))
}

/// Verifies regular-file type, UID, strict `0600` permissions, and reads up to
/// [`MAX_CONFIG_TOML_BYTES`].
fn read_verified_config_file(file: File, path: &Path) -> MakerConfigResult<Vec<u8>> {
    let meta = file.metadata().map_err(|source| MakerConfigError::Io {
        context: "fstat config file",
        source,
    })?;
    if !meta.is_file() {
        return Err(MakerConfigError::UnsafePath {
            reason: format!("config path `{}` is not a regular file", path.display()),
        });
    }

    let mode = meta.permissions().mode() & POSIX_MODE_MASK;
    if meta.uid() != current_euid() || (mode & FORBIDDEN_CONFIG_FILE_BITS) != 0 {
        return Err(MakerConfigError::InsecurePermissions {
            path: path.to_path_buf(),
            mode,
        });
    }

    let max_bytes = MAX_CONFIG_TOML_BYTES as u64;
    let file_len = meta.len();
    if file_len > max_bytes {
        return Err(MakerConfigError::PayloadTooLarge {
            actual_bytes: file_len,
            max_bytes,
        });
    }

    let initial_cap = usize::try_from(file_len)
        .unwrap_or(INITIAL_READ_CAPACITY_CAP)
        .min(INITIAL_READ_CAPACITY_CAP);
    let mut buf = Vec::with_capacity(initial_cap);
    let read_limit = max_bytes.saturating_add(1);
    file.take(read_limit)
        .read_to_end(&mut buf)
        .map_err(|source| MakerConfigError::Io {
            context: "read config file",
            source,
        })?;

    if (buf.len() as u64) > max_bytes {
        return Err(MakerConfigError::PayloadTooLarge {
            actual_bytes: buf.len() as u64,
            max_bytes,
        });
    }

    Ok(buf)
}

/// Maps `open`/`openat` OS errors into typed [`MakerConfigError`] variants, classifying `ELOOP`
/// and macOS `ENOTDIR`-on-symlink as [`MakerConfigError::SymlinkRejected`].
fn map_open_error(
    target_path: &Path,
    not_found_path: &Path,
    source: std::io::Error,
    context: &'static str,
) -> MakerConfigError {
    if source.kind() == ErrorKind::NotFound {
        return MakerConfigError::NotFound {
            path: not_found_path.to_path_buf(),
        };
    }
    if source.raw_os_error() == Some(libc::ELOOP) {
        return MakerConfigError::SymlinkRejected {
            path: target_path.to_path_buf(),
        };
    }
    if source.raw_os_error() == Some(libc::ENOTDIR)
        && fs::symlink_metadata(target_path).is_ok_and(|meta| meta.file_type().is_symlink())
    {
        return MakerConfigError::SymlinkRejected {
            path: target_path.to_path_buf(),
        };
    }
    MakerConfigError::Io { context, source }
}

/// Returns the effective UID of the current process.
fn current_euid() -> u32 {
    // SAFETY: `geteuid(2)` is thread-safe, takes no arguments, and has no error condition.
    unsafe { libc::geteuid() }
}

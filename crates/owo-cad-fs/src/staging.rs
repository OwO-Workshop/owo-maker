//! Fail-closed atomic staging, staging root resolution, and path-hygiene primitives.

use std::ffi::{CString, OsStr, OsString};
use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Component, Path, PathBuf};

use crate::error::{CadFsError, CadFsResult};

/// Primary environment variable overriding the CAD staging root directory.
pub const ENV_OWO_CAD_TMPDIR: &str = "OWO_CAD_TMPDIR";
/// Secondary shared OwO environment variable overriding the staging root directory.
pub const ENV_OWO_TMP_DIR: &str = "OWO_TMP_DIR";
/// CI runner temporary directory environment variable fallback.
pub const ENV_RUNNER_TEMP: &str = "RUNNER_TEMP";
/// Workspace-local fallback directory name created when no temp environment variable is set.
pub const WORKSPACE_FALLBACK_TMP_DIR: &str = ".owo-cad-tmp";
/// Required POSIX mode for all private staging directories (`rwx------`).
pub const PRIVATE_DIR_MODE: u32 = 0o700;
/// Required POSIX mode for all private staged files (`rw-------`).
pub const PRIVATE_FILE_MODE: u32 = 0o600;

/// Full 12-bit POSIX permission mask (`setuid`/`setgid`/`sticky` + `rwx` for user/group/other).
const POSIX_MODE_MASK: u32 = 0o7777;
/// Bitmask detecting forbidden group- or world-writable directory permissions (`----w--w-`).
const FORBIDDEN_GROUP_WORLD_WRITE_MASK: u32 = 0o022;
/// Bitmask detecting any group, world, or special (`setuid`/`setgid`/`sticky`) mode bits on files.
const FORBIDDEN_PRIVATE_FILE_BITS: u32 = 0o7077;
/// Random byte count used for unguessable staging names (128 bits = 32 lowercase hex chars).
const TEMP_TOKEN_BYTES: usize = 16;
/// Initial pre-allocation ceiling (64 KiB) for bounded reads to avoid sparse-file OOM spikes.
const INITIAL_READ_CAPACITY_CAP: usize = 64 * 1024;
/// Forbidden shared system temp directories on macOS (`ADR-0002` / `ADR-0015`).
const FORBIDDEN_SYSTEM_TEMP_ROOTS: [&str; 2] = ["/tmp", "/private/tmp"];

/// RAII drop guard that removes an uncommitted staging file from disk.
#[derive(Debug)]
struct TempPathGuard {
    /// Staging file path removed on drop while `armed` is `true`.
    path: PathBuf,
    /// Whether `Drop` should unlink `path`.
    armed: bool,
}

impl TempPathGuard {
    /// Creates an armed guard for `path`.
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    /// Returns the staged temporary file path.
    fn path(&self) -> &Path {
        &self.path
    }

    /// Disarms automatic cleanup after an atomic commit succeeds.
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempPathGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// RAII private temporary directory created at `0o700` inside an owned staging parent.
/// Dropping removes the directory tree recursively unless [`StagedTempDir::keep`] is called.
#[derive(Debug)]
pub struct StagedTempDir {
    /// Armed directory path removed recursively on drop, or `None` once disarmed via `keep()`.
    path: Option<PathBuf>,
}

impl StagedTempDir {
    /// Creates a uniquely named `0o700` temporary directory inside `parent_dir` using a 128-bit
    /// OS CSPRNG hex suffix. Rejects forbidden `/tmp` and `/private/tmp` parents, symlinks,
    /// unsafe prefixes, and group/world-writable directories.
    pub fn create(parent_dir: &Path, prefix: &str) -> CadFsResult<Self> {
        validate_prefix_component(prefix)?;
        let canonical_parent = ensure_safe_staging_dir(parent_dir)?;

        let token = generate_random_hex_token()?;
        let staged_path = canonical_parent.join(format!("{prefix}-{token}"));

        let mut builder = DirBuilder::new();
        builder.mode(PRIVATE_DIR_MODE);
        builder
            .create(&staged_path)
            .map_err(|source| CadFsError::Io {
                context: "create staged private temp directory",
                source,
            })?;

        // Arm RAII cleanup immediately after `mkdir` so any subsequent verification failure
        // cannot leak the newly created directory.
        let staged = Self {
            path: Some(staged_path.clone()),
        };

        let dir_fd = open_dir_nofollow(&staged_path)?;
        verify_dir_fd(&staged_path, &dir_fd, true)?;

        Ok(staged)
    }

    /// Returns the path of the staged temporary directory.
    pub fn path(&self) -> &Path {
        self.path.as_deref().unwrap_or_else(|| Path::new(""))
    }

    /// Disarms RAII recursive cleanup and transfers directory ownership to the caller.
    pub fn keep(mut self) -> PathBuf {
        self.path.take().unwrap_or_default()
    }
}

impl Drop for StagedTempDir {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = fs::remove_dir_all(path);
        }
    }
}

/// RAII staging file created at `0o600` with `O_NOFOLLOW` inside an owned `0o700` directory.
/// Dropping before [`StagedPrivateFile::commit`] closes the descriptor and unlinks the temp file.
#[derive(Debug)]
pub struct StagedPrivateFile {
    /// Canonicalized `0o700` parent directory holding the temp file and commit target.
    dir: PathBuf,
    // Declared before `guard` so Rust drops `file` (closing the fd) before `guard` unlinks it.
    /// Open write-only descriptor for the uncommitted temp file.
    file: File,
    /// RAII drop guard that removes the temp file unless disarmed after `rename(2)`.
    guard: TempPathGuard,
}

impl StagedPrivateFile {
    /// Creates a uniquely named `0o600` temp file inside `dir` with `create_new(true)` and
    /// `O_NOFOLLOW`, enforcing `0o600` via `fchmod` regardless of process umask. Rejects
    /// forbidden `/tmp` and `/private/tmp` directories.
    pub fn create(dir: &Path) -> CadFsResult<Self> {
        let canonical_dir = ensure_safe_staging_dir(dir)?;
        let token = generate_random_hex_token()?;
        let temp_path = canonical_dir.join(format!(".owo-cad-tmp-{token}"));

        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(PRIVATE_FILE_MODE)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&temp_path)
            .map_err(|source| CadFsError::Io {
                context: "create staged private temp file",
                source,
            })?;

        // Arm the RAII cleanup guard immediately after `open` so a `set_permissions` failure
        // cannot leak the newly created temp file.
        let staged = Self {
            dir: canonical_dir,
            file,
            guard: TempPathGuard::new(temp_path),
        };

        // Explicitly enforce `0600` via `fchmod` on the open fd regardless of process umask.
        staged
            .file
            .set_permissions(Permissions::from_mode(PRIVATE_FILE_MODE))
            .map_err(|source| CadFsError::Io {
                context: "set 0600 permissions on staged temp file",
                source,
            })?;

        Ok(staged)
    }

    /// Returns the uncommitted staging file path while still staged.
    pub fn temp_path(&self) -> &Path {
        self.guard.path()
    }

    /// Writes `bytes`, flushes data via `sync_all()`, atomically renames onto `filename`,
    /// and syncs the parent directory for APFS crash durability.
    pub fn commit(mut self, filename: &Path, bytes: &[u8]) -> CadFsResult<PathBuf> {
        validate_single_filename(filename)?;
        // `validate_safe_subpath` also rejects an existing symlink at `target_path`.
        let target_path = validate_safe_subpath(&self.dir, filename)?;

        self.file
            .write_all(bytes)
            .map_err(|source| CadFsError::Io {
                context: "write staged private temp file",
                source,
            })?;
        self.file.sync_all().map_err(|source| CadFsError::Io {
            context: "sync staged private temp file",
            source,
        })?;

        let Self {
            dir,
            file,
            mut guard,
        } = self;
        drop(file);

        fs::rename(guard.path(), &target_path).map_err(|source| CadFsError::Io {
            context: "atomic rename of staged private file",
            source,
        })?;
        guard.disarm();

        let dir_handle = open_dir_nofollow(&dir)?;
        dir_handle.sync_all().map_err(|source| CadFsError::Io {
            context: "sync parent private directory",
            source,
        })?;

        Ok(target_path)
    }
}

/// Resolves and secures the CAD staging root using process environment variables with strict
/// precedence: `OWO_CAD_TMPDIR` -> `OWO_TMP_DIR` -> `RUNNER_TEMP` -> `<workspace_root>/.owo-cad-tmp`.
///
/// Rejects `/tmp`, `/private/tmp` (and their descendants), relative env paths, `..` traversal,
/// symlinks, and group- or world-writable directories (`0o022`).
pub fn resolve_staging_root(workspace_root: &Path) -> CadFsResult<PathBuf> {
    resolve_staging_root_with_env(workspace_root, |key| std::env::var_os(key))
}

/// Resolves and secures the CAD staging root using a caller-supplied environment lookup seam,
/// enabling deterministic parallel unit tests without mutating process environment variables.
pub fn resolve_staging_root_with_env<F>(
    workspace_root: &Path,
    mut get_env: F,
) -> CadFsResult<PathBuf>
where
    F: FnMut(&str) -> Option<OsString>,
{
    let env_candidate = [ENV_OWO_CAD_TMPDIR, ENV_OWO_TMP_DIR, ENV_RUNNER_TEMP]
        .into_iter()
        .find_map(|key| {
            get_env(key).and_then(|value| {
                if value.is_empty() {
                    None
                } else {
                    Some((key, PathBuf::from(value)))
                }
            })
        });

    let candidate = match env_candidate {
        Some((key, path)) => {
            validate_dir_path_lexical(&path)?;
            if !path.is_absolute() {
                return Err(CadFsError::UnsafePath {
                    reason: format!("environment variable `{key}` must be an absolute path"),
                });
            }
            path
        }
        None => {
            validate_dir_path_lexical(workspace_root)?;
            let normalized_workspace = strip_trailing_slashes(workspace_root);
            reject_forbidden_system_temp_path(&normalized_workspace)?;
            if let Ok(meta) = fs::symlink_metadata(&normalized_workspace)
                && meta.file_type().is_symlink()
            {
                return Err(CadFsError::SymlinkRejected {
                    path: normalized_workspace,
                });
            }
            normalized_workspace.join(WORKSPACE_FALLBACK_TMP_DIR)
        }
    };

    ensure_safe_staging_dir(&candidate)
}

/// Ensures `path` exists as a non-symlink directory with mode `0o700` owned by the current user.
///
/// Fails closed with [`CadFsError::SymlinkRejected`] if `path` (or any created parent component)
/// is a symlink, [`CadFsError::UnsafePath`] on traversal/control characters, or
/// [`CadFsError::InsecurePermissions`] if an existing directory is group- or world-writable
/// (`mode & 0o022 != 0`) or owned by another UID.
pub fn ensure_private_dir(path: &Path) -> CadFsResult<PathBuf> {
    validate_dir_path_lexical(path)?;
    let normalized = strip_trailing_slashes(path);

    match fs::symlink_metadata(&normalized) {
        Ok(_) => {}
        Err(err) if err.kind() == ErrorKind::NotFound => {
            create_missing_private_dirs(&normalized)?;
        }
        Err(source) => {
            return Err(CadFsError::Io {
                context: "inspect private directory metadata",
                source,
            });
        }
    }

    let dir_fd = open_dir_nofollow(&normalized)?;
    verify_dir_fd(&normalized, &dir_fd, true)?;
    fs::canonicalize(&normalized).map_err(|source| CadFsError::Io {
        context: "canonicalize private directory",
        source,
    })
}

/// Atomically writes `bytes` to `filename` inside `0o700` directory `dir` via a `0o600`
/// same-filesystem temp file, `sync_all()`, and `rename(2)`.
pub fn atomic_write_private(
    dir: &Path,
    filename: impl AsRef<Path>,
    bytes: &[u8],
) -> CadFsResult<PathBuf> {
    let filename = filename.as_ref();
    // Validate `filename` before any directory creation or staging side effects (`PROG-064`).
    validate_single_filename(filename)?;
    let staged = StagedPrivateFile::create(dir)?;
    staged.commit(filename, bytes)
}

/// Validates that relative path `rel` contains no NULs, control chars, `.`, `..`, trailing/empty
/// path segments, or symlink escapes, and stays strictly contained inside `root`.
pub fn validate_safe_subpath(root: &Path, rel: &Path) -> CadFsResult<PathBuf> {
    validate_dir_path_lexical(root)?;
    let normal_parts = extract_safe_relative_parts(rel)?;
    let normalized_root = strip_trailing_slashes(root);
    let _root_fd = open_dir_nofollow(&normalized_root)?;

    let canonical_root = fs::canonicalize(&normalized_root).map_err(|source| CadFsError::Io {
        context: "canonicalize root directory",
        source,
    })?;

    // Walk component-by-component to detect intermediate symlinks before canonicalization.
    let mut current = canonical_root.clone();
    let mut existing_prefix = true;
    for part in normal_parts {
        current.push(part);
        if existing_prefix {
            match fs::symlink_metadata(&current) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(CadFsError::SymlinkRejected { path: current });
                    }
                    let canonical_cur =
                        fs::canonicalize(&current).map_err(|source| CadFsError::Io {
                            context: "canonicalize subpath component",
                            source,
                        })?;
                    if !canonical_cur.starts_with(&canonical_root) {
                        return Err(CadFsError::PathEscapesRoot {
                            path: canonical_cur,
                            root: canonical_root,
                        });
                    }
                }
                Err(err) if err.kind() == ErrorKind::NotFound => {
                    existing_prefix = false;
                }
                Err(source) => {
                    return Err(CadFsError::Io {
                        context: "inspect subpath component",
                        source,
                    });
                }
            }
        }
    }

    Ok(current)
}

/// Reads a private regular file at `rel` inside `root`, refusing symlinks, FIFOs, and insecure
/// permissions (`mode & 0o7077 != 0` on files, `mode & 0o022 != 0` on root/intermediate dirs, or
/// foreign UID), and enforcing `max_bytes` before and after reading.
pub fn read_bounded_private(root: &Path, rel: &Path, max_bytes: u64) -> CadFsResult<Vec<u8>> {
    validate_dir_path_lexical(root)?;
    let normal_parts = extract_safe_relative_parts(rel)?;
    let normalized_root = strip_trailing_slashes(root);
    let root_fd = open_dir_nofollow(&normalized_root)?;
    verify_dir_fd(&normalized_root, &root_fd, false)?;

    let (file, resolved_path) =
        open_regular_file_via_openat(&root_fd, &normalized_root, &normal_parts)?;

    let meta = file.metadata().map_err(|source| CadFsError::Io {
        context: "fstat private file",
        source,
    })?;
    if !meta.is_file() {
        return Err(CadFsError::UnsafePath {
            reason: "target path is not a regular file".to_owned(),
        });
    }

    let mode = meta.permissions().mode() & POSIX_MODE_MASK;
    if meta.uid() != current_euid() || (mode & FORBIDDEN_PRIVATE_FILE_BITS) != 0 {
        return Err(CadFsError::InsecurePermissions {
            path: resolved_path,
            mode,
        });
    }

    let file_len = meta.len();
    if file_len > max_bytes {
        return Err(CadFsError::PayloadTooLarge {
            actual_bytes: file_len,
            max_bytes,
        });
    }

    let initial_cap = usize::try_from(file_len)
        .unwrap_or(INITIAL_READ_CAPACITY_CAP)
        .min(INITIAL_READ_CAPACITY_CAP);
    let mut buf = Vec::with_capacity(initial_cap);

    // saturating_add - reading `max_bytes + 1` detects concurrent growth while avoiding overflow at `u64::MAX`.
    let read_limit = max_bytes.saturating_add(1);
    file.take(read_limit)
        .read_to_end(&mut buf)
        .map_err(|source| CadFsError::Io {
            context: "read bounded private file",
            source,
        })?;

    if (buf.len() as u64) > max_bytes {
        return Err(CadFsError::PayloadTooLarge {
            actual_bytes: buf.len() as u64,
            max_bytes,
        });
    }

    Ok(buf)
}

/// Validates that `path` is non-empty and free of NUL, ASCII control bytes, and Unicode control
/// characters (`RULE-027` shared check for staging and subprocess paths).
pub(crate) fn check_clean_path(path: &Path, label: &str) -> Result<(), String> {
    let raw = path.as_os_str().as_encoded_bytes();
    if raw.is_empty() {
        return Err(format!("{label} must not be empty"));
    }
    if raw.iter().any(|&b| b.is_ascii_control()) {
        return Err(format!(
            "{label} must not contain NUL or ASCII control bytes"
        ));
    }
    if let Some(utf8) = path.to_str()
        && utf8.chars().any(char::is_control)
    {
        return Err(format!(
            "{label} must not contain Unicode control characters"
        ));
    }
    Ok(())
}

/// Validates and creates/secures `path` as a `0o700` staging directory outside `/tmp` and
/// `/private/tmp`, checking both lexical and canonical ancestors before touching the filesystem.
fn ensure_safe_staging_dir(path: &Path) -> CadFsResult<PathBuf> {
    validate_dir_path_lexical(path)?;
    reject_forbidden_system_temp_path(path)?;
    reject_forbidden_canonical_ancestor(path)?;

    let canonical_dir = ensure_private_dir(path)?;
    reject_forbidden_system_temp_path(&canonical_dir)?;
    Ok(canonical_dir)
}

/// Rejects paths equal to or nested inside macOS shared system temp directories (`/tmp` or `/private/tmp`).
fn reject_forbidden_system_temp_path(path: &Path) -> CadFsResult<()> {
    let normalized = strip_trailing_slashes(path);
    for forbidden in FORBIDDEN_SYSTEM_TEMP_ROOTS {
        if normalized.starts_with(Path::new(forbidden)) {
            return Err(CadFsError::ForbiddenTempRoot {
                path: path.to_path_buf(),
                reason: "shared system temp directories (/tmp, /private/tmp) are forbidden",
            });
        }
    }
    Ok(())
}

/// Checks the nearest existing ancestor of `path` (or `.` for relative nonexistent paths) before
/// creating directories so neither a symlinked ancestor nor a `/private/tmp` cwd can write inside
/// shared system temp (`PROG-064`). Also classifies dangling symlinks as `ForbiddenTempRoot` or
/// `SymlinkRejected` instead of `Io`.
fn reject_forbidden_canonical_ancestor(path: &Path) -> CadFsResult<()> {
    let mut probe = Some(strip_trailing_slashes(path));
    while let Some(current) = probe {
        match fs::symlink_metadata(&current) {
            Ok(meta) => match fs::canonicalize(&current) {
                Ok(canonical) => {
                    reject_forbidden_system_temp_path(&canonical)?;
                    return Ok(());
                }
                Err(err) if err.kind() == ErrorKind::NotFound && meta.file_type().is_symlink() => {
                    if let Ok(target) = fs::read_link(&current) {
                        reject_forbidden_system_temp_path(&target)?;
                    }
                    return Err(CadFsError::SymlinkRejected { path: current });
                }
                Err(source) => {
                    return Err(CadFsError::Io {
                        context: "canonicalize staging ancestor",
                        source,
                    });
                }
            },
            Err(err) if err.kind() == ErrorKind::NotFound => {
                probe = current
                    .parent()
                    .filter(|parent| !parent.as_os_str().is_empty())
                    .map(Path::to_path_buf);
            }
            Err(source) => {
                return Err(CadFsError::Io {
                    context: "inspect staging ancestor metadata",
                    source,
                });
            }
        }
    }

    if !path.is_absolute() {
        let canonical_cwd = fs::canonicalize(Path::new(".")).map_err(|source| CadFsError::Io {
            context: "canonicalize current working directory",
            source,
        })?;
        reject_forbidden_system_temp_path(&canonical_cwd)?;
    }

    Ok(())
}

/// Validates that a `StagedTempDir` prefix is a single safe filename fragment without separators.
fn validate_prefix_component(prefix: &str) -> CadFsResult<()> {
    if prefix.contains(['/', '\\']) {
        return Err(CadFsError::UnsafePath {
            reason: "staged directory prefix must not contain path separators".to_owned(),
        });
    }
    validate_single_filename(Path::new(prefix))
}

/// Validates a directory path lexically (non-empty, no control bytes/chars, no `..`).
fn validate_dir_path_lexical(path: &Path) -> CadFsResult<()> {
    check_clean_path(path, "directory path").map_err(|reason| CadFsError::UnsafePath { reason })?;
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(CadFsError::UnsafePath {
            reason: "directory path must not contain `..` traversal components".to_owned(),
        });
    }
    Ok(())
}

/// Validates that `filename` is a single normal relative component safe for atomic writes.
fn validate_single_filename(filename: &Path) -> CadFsResult<()> {
    let parts = extract_safe_relative_parts(filename)?;
    if parts.len() != 1 {
        return Err(CadFsError::UnsafePath {
            reason: "atomic write filename must be a single path component".to_owned(),
        });
    }
    Ok(())
}

/// Splits a relative subpath directly on `/` bytes so trailing slashes, consecutive slashes, and
/// embedded `.` or `..` segments cannot be silently normalized away by `Path::components()`.
fn extract_safe_relative_parts(rel: &Path) -> CadFsResult<Vec<&OsStr>> {
    check_clean_path(rel, "relative subpath")
        .map_err(|reason| CadFsError::UnsafePath { reason })?;
    if rel.is_absolute() {
        return Err(CadFsError::UnsafePath {
            reason: "subpath must be relative to root".to_owned(),
        });
    }

    let mut normal_parts = Vec::new();
    for segment in rel.as_os_str().as_bytes().split(|&b| b == b'/') {
        match segment {
            b"" => {
                return Err(CadFsError::UnsafePath {
                    reason: "subpath must not contain empty, leading, or trailing `/` segments"
                        .to_owned(),
                });
            }
            b".." => {
                return Err(CadFsError::UnsafePath {
                    reason: "subpath must not contain `..` traversal components".to_owned(),
                });
            }
            b"." => {
                return Err(CadFsError::UnsafePath {
                    reason: "subpath must not contain `.` directory components".to_owned(),
                });
            }
            other => normal_parts.push(OsStr::from_bytes(other)),
        }
    }
    Ok(normal_parts)
}

/// Strips trailing `/` bytes (preserving `"/"`) so POSIX `lstat` / `O_NOFOLLOW` cannot be
/// bypassed on macOS by passing a symlink directory with a trailing slash.
fn strip_trailing_slashes(path: &Path) -> PathBuf {
    let bytes = path.as_os_str().as_bytes();
    let mut end = bytes.len();
    while end > 1 && bytes[end - 1] == b'/' {
        end -= 1;
    }
    PathBuf::from(OsStr::from_bytes(&bytes[..end]))
}

/// Opens a directory with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW` to refuse symlinks race-free.
fn open_dir_nofollow(path: &Path) -> CadFsResult<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)
        .map_err(|source| {
            map_open_dir_error(path, source, "open private directory with O_NOFOLLOW")
        })
}

/// Verifies ownership and POSIX mode on an open directory fd (`fstat`), optionally tightening
/// to `0o700` via `fchmod` on the same fd (eliminating `lstat -> chmod` TOCTOU races).
fn verify_dir_fd(path: &Path, dir_file: &File, tighten_to_0700: bool) -> CadFsResult<()> {
    let meta = dir_file.metadata().map_err(|source| CadFsError::Io {
        context: "fstat private directory",
        source,
    })?;
    if !meta.is_dir() {
        return Err(CadFsError::UnsafePath {
            reason: format!("expected directory at `{}`", path.display()),
        });
    }
    let mode = meta.permissions().mode() & POSIX_MODE_MASK;
    if meta.uid() != current_euid() || (mode & FORBIDDEN_GROUP_WORLD_WRITE_MASK) != 0 {
        return Err(CadFsError::InsecurePermissions {
            path: path.to_path_buf(),
            mode,
        });
    }
    if tighten_to_0700 && mode != PRIVATE_DIR_MODE {
        dir_file
            .set_permissions(Permissions::from_mode(PRIVATE_DIR_MODE))
            .map_err(|source| CadFsError::Io {
                context: "tighten private directory permissions to 0700",
                source,
            })?;
    }
    Ok(())
}

/// Creates each missing leaf directory component with mode `0o700`, walking via `symlink_metadata`
/// so symlink ancestors are rejected rather than followed, and verifying any raced `AlreadyExists`.
fn create_missing_private_dirs(path: &Path) -> CadFsResult<()> {
    let mut missing_stack = Vec::new();
    let mut probe = path;
    loop {
        match fs::symlink_metadata(probe) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(CadFsError::SymlinkRejected {
                        path: probe.to_path_buf(),
                    });
                }
                if !meta.is_dir() {
                    return Err(CadFsError::UnsafePath {
                        reason: format!("ancestor `{}` is not a directory", probe.display()),
                    });
                }
                break;
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                missing_stack.push(probe.to_path_buf());
                match probe.parent() {
                    Some(parent) if !parent.as_os_str().is_empty() => probe = parent,
                    _ => break,
                }
            }
            Err(source) => {
                return Err(CadFsError::Io {
                    context: "inspect ancestor directory metadata",
                    source,
                });
            }
        }
    }

    let mut builder = DirBuilder::new();
    builder.mode(PRIVATE_DIR_MODE);

    for dir in missing_stack.into_iter().rev() {
        match builder.create(&dir) {
            Ok(()) => {
                let fd = open_dir_nofollow(&dir)?;
                verify_dir_fd(&dir, &fd, true)?;
            }
            Err(err) if err.kind() == ErrorKind::AlreadyExists => {
                // Fail closed if a concurrent race created a symlink, foreign dir, or 0o022 dir.
                let fd = open_dir_nofollow(&dir)?;
                verify_dir_fd(&dir, &fd, false)?;
            }
            Err(source) => {
                return Err(CadFsError::Io {
                    context: "create private 0700 directory",
                    source,
                });
            }
        }
    }
    Ok(())
}

/// Walks `normal_parts` under `root_fd` using `openat(2)` with `O_NOFOLLOW` on every component,
/// verifying UID and non-`0o022` permissions on each intermediate directory and using `O_NONBLOCK`
/// on the final leaf so neither intermediate symlink swaps nor FIFOs slip past.
fn open_regular_file_via_openat(
    root_fd: &File,
    root_path: &Path,
    normal_parts: &[&OsStr],
) -> CadFsResult<(File, PathBuf)> {
    let (leaf, intermediates) =
        normal_parts
            .split_last()
            .ok_or_else(|| CadFsError::UnsafePath {
                reason: "subpath must contain at least one path segment".to_owned(),
            })?;

    let mut current_path = root_path.to_path_buf();
    let mut owned_dir: Option<File> = None;

    for part in intermediates {
        current_path.push(part);
        let parent_raw = owned_dir
            .as_ref()
            .map_or_else(|| root_fd.as_raw_fd(), AsRawFd::as_raw_fd);
        let c_part = cstring_from_os_str(part)?;
        // SAFETY: `parent_raw` is an open directory fd owned by `root_fd` or `owned_dir`, and
        // `c_part.as_ptr()` is a valid NUL-terminated single path segment.
        let next_fd = unsafe {
            libc::openat(
                parent_raw,
                c_part.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if next_fd < 0 {
            return Err(map_open_dir_error(
                &current_path,
                std::io::Error::last_os_error(),
                "open intermediate private directory",
            ));
        }
        // SAFETY: `next_fd >= 0` is a freshly opened owned file descriptor returned by `openat`.
        let dir_file = File::from(unsafe { OwnedFd::from_raw_fd(next_fd) });
        verify_dir_fd(&current_path, &dir_file, false)?;
        owned_dir = Some(dir_file);
    }

    current_path.push(leaf);
    let parent_dir = owned_dir.as_ref().unwrap_or(root_fd);
    let file = open_file_nofollow(parent_dir, leaf).map_err(|source| {
        if source.kind() == std::io::ErrorKind::InvalidInput {
            CadFsError::UnsafePath {
                reason: "path component contains interior NUL byte".to_owned(),
            }
        } else {
            map_open_dir_error(&current_path, source, "open private file for bounded read")
        }
    })?;
    Ok((file, current_path))
}

/// Opens `file_name` relative to open directory descriptor `dir_fd` with
/// `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`.
///
/// Prevents parent-directory TOCTOU races, rejects leaf symlinks, and avoids blocking on FIFOs.
pub fn open_file_nofollow(dir_fd: &File, file_name: &OsStr) -> std::io::Result<File> {
    let c_name = CString::new(file_name.as_bytes()).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "filename contains interior NUL byte",
        )
    })?;
    // SAFETY: `dir_fd.as_raw_fd()` is a live open directory descriptor owned by `dir_fd`, and
    // `c_name.as_ptr()` is a valid NUL-terminated single filename.
    let raw_fd = unsafe {
        libc::openat(
            dir_fd.as_raw_fd(),
            c_name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if raw_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `raw_fd >= 0` is a freshly opened owned file descriptor returned by `openat(2)`.
    let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    Ok(File::from(owned))
}

/// RAII exclusive advisory `flock(LOCK_EX)` guard on a `0600` `O_NOFOLLOW` lockfile.
#[derive(Debug)]
pub struct FileLockGuard(File);

impl FileLockGuard {
    /// Opens or creates `path` with `0600` permissions and `O_NOFOLLOW | O_CLOEXEC`, then acquires
    /// a blocking exclusive `flock(LOCK_EX)`.
    pub fn lock_exclusive(path: &Path) -> std::io::Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(PRIVATE_FILE_MODE)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)?;
        // SAFETY: `file` is a valid open file descriptor owned by this process.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Self(file))
    }
}

impl Drop for FileLockGuard {
    fn drop(&mut self) {
        // SAFETY: `self.0` is a valid open file descriptor owned by this guard.
        unsafe {
            libc::flock(self.0.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

/// Converts a single validated `OsStr` path component into a `CString` for `openat(2)`.
fn cstring_from_os_str(part: &OsStr) -> CadFsResult<CString> {
    CString::new(part.as_bytes()).map_err(|_| CadFsError::UnsafePath {
        reason: "path component contains interior NUL byte".to_owned(),
    })
}

/// Maps `open`/`openat` OS errors into typed `CadFsError` variants.
/// On macOS XNU, `O_DIRECTORY | O_NOFOLLOW` on a symlink returns `ENOTDIR` instead of `ELOOP`,
/// so we inspect `symlink_metadata` on `ENOTDIR` to classify symlinks as `SymlinkRejected`.
fn map_open_dir_error(path: &Path, source: std::io::Error, context: &'static str) -> CadFsError {
    match source.raw_os_error() {
        Some(libc::ELOOP) => CadFsError::SymlinkRejected {
            path: path.to_path_buf(),
        },
        Some(libc::ENOTDIR) => {
            if fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink()) {
                CadFsError::SymlinkRejected {
                    path: path.to_path_buf(),
                }
            } else {
                CadFsError::UnsafePath {
                    reason: format!("expected directory at `{}`", path.display()),
                }
            }
        }
        _ => CadFsError::Io { context, source },
    }
}

/// Returns the process effective UID via `geteuid(2)`.
#[must_use]
pub fn current_euid() -> u32 {
    // SAFETY: `geteuid` takes no arguments, has no preconditions, and never fails.
    unsafe { libc::geteuid() }
}

/// Generates a 32-character lowercase hexadecimal CSPRNG token for temporary staging names.
fn generate_random_hex_token() -> CadFsResult<String> {
    let mut raw = [0_u8; TEMP_TOKEN_BYTES];
    getrandom::fill(&mut raw).map_err(|err| CadFsError::RandomFailed {
        reason: err.to_string(),
    })?;
    let mut hex = String::with_capacity(TEMP_TOKEN_BYTES * 2);
    const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";
    for byte in raw {
        hex.push(HEX_DIGITS[usize::from(byte >> 4)] as char);
        hex.push(HEX_DIGITS[usize::from(byte & 0x0F)] as char);
    }
    Ok(hex)
}

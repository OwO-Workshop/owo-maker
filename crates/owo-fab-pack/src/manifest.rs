//! Deterministic FIPS 180-4 SHA-256 hashing and `release-manifest.json` emission.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use owo_cad_fs::{Sha256Hasher, atomic_write_private, encode_hex_lower, sha256_hex};
use serde::{Deserialize, Serialize};

use crate::error::{FabPackError, FabPackResult};
use crate::gates::{GateSnapshot, ReleaseMode};

/// Schema version written into every `release-manifest.json`.
pub const RELEASE_MANIFEST_SCHEMA_VERSION: u32 = 1;
/// Canonical manifest filename placed at the release bundle root.
pub const RELEASE_MANIFEST_FILENAME: &str = "release-manifest.json";
/// Chunk size used when streaming files through SHA-256 (`64 KiB`).
const HASH_READ_CHUNK_BYTES: usize = 64 * 1024;
/// Maximum file size permitted when hashing release artifacts (`512 MiB`).
const MAX_RELEASE_FILE_BYTES: u64 = 512 * 1024 * 1024;

/// Computes a lowercase 64-character SHA-256 hex digest over `bytes`.
pub fn sha256_hex_bytes(bytes: &[u8]) -> String {
    sha256_hex(bytes)
}

/// Computes `(byte_size, lowercase_sha256_hex)` for regular file `path` via streaming reads.
pub fn sha256_hex_file(path: &Path) -> FabPackResult<(u64, String)> {
    let meta = fs::symlink_metadata(path).map_err(|source| FabPackError::Io {
        context: "inspect release artifact before hashing",
        source,
    })?;
    if meta.file_type().is_symlink() {
        return Err(FabPackError::PackageLayoutViolation {
            reason: format!(
                "symlink not allowed inside release bundle: {}",
                path.display()
            ),
        });
    }
    if !meta.file_type().is_file() {
        return Err(FabPackError::PackageLayoutViolation {
            reason: format!(
                "expected regular file inside release bundle: {}",
                path.display()
            ),
        });
    }
    let mut file = File::open(path).map_err(|source| FabPackError::Io {
        context: "open release artifact for SHA-256 hashing",
        source,
    })?;
    let mut hasher = Sha256Hasher::new();
    let mut buf = [0_u8; HASH_READ_CHUNK_BYTES];
    let mut total_bytes: u64 = 0;

    loop {
        let n = file.read(&mut buf).map_err(|source| FabPackError::Io {
            context: "read release artifact for SHA-256 hashing",
            source,
        })?;
        if n == 0 {
            break;
        }
        total_bytes = total_bytes.saturating_add(n as u64);
        if total_bytes > MAX_RELEASE_FILE_BYTES {
            return Err(FabPackError::PackageLayoutViolation {
                reason: format!(
                    "release artifact `{}` exceeds maximum size of {MAX_RELEASE_FILE_BYTES} bytes",
                    path.display()
                ),
            });
        }
        hasher.update(&buf[..n]);
    }

    Ok((total_bytes, encode_hex_lower(&hasher.finalize())))
}

/// Release bundle family identifier recorded in `release-manifest.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BundleKind {
    /// PCBWay turnkey release bundle (`01`–`05` unzipped directories).
    PcbWayTurnkey,
    /// Bambu Lab 3D print release bundle (`.3mf`, `.step`, `printability-report.json`).
    BambuLabPrint,
}

/// Deterministic file entry recorded in `release-manifest.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestFileEntry {
    /// Forward-slash relative path from the bundle root.
    pub relpath: String,
    /// File size in bytes (strictly `> 0`).
    pub bytes: u64,
    /// Lowercase 64-character SHA-256 hex digest.
    pub sha256: String,
}

/// Deterministic SHA-256 sign-off manifest written to `release-manifest.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseManifest {
    /// Manifest schema version (currently `1`).
    pub schema_version: u32,
    /// Kind of release bundle (`pcb_way_turnkey` or `bambu_lab_print`).
    pub bundle_kind: BundleKind,
    /// Target board or hardware assembly identifier.
    pub target: String,
    /// Revision label (e.g., `"rev-a"`).
    pub revision: String,
    /// Requested release mode (`prototype` or `production`).
    pub release_mode: ReleaseMode,
    /// Evaluated declarative release gates snapshot from `hardware/release-gates.toml`.
    pub gates: GateSnapshot,
    /// Sorted inventory of every non-manifest file in the bundle with byte sizes and SHA-256 digests.
    pub files: Vec<ManifestFileEntry>,
}

/// Recursively walks `root`, rejecting symlinks, 0-byte files, and (when configured) top-level `.zip`
/// files, and returns deterministic sorted [`ManifestFileEntry`] records excluding `release-manifest.json`.
pub fn collect_bundle_files(
    root: &Path,
    forbid_top_level_zip: bool,
) -> FabPackResult<Vec<ManifestFileEntry>> {
    if !root.is_dir() {
        return Err(FabPackError::PackageLayoutViolation {
            reason: format!("release directory does not exist: {}", root.display()),
        });
    }

    let mut collected: BTreeMap<String, ManifestFileEntry> = BTreeMap::new();
    walk_bundle_dir(root, root, forbid_top_level_zip, &mut collected)?;

    if collected.is_empty() {
        return Err(FabPackError::PackageLayoutViolation {
            reason: format!(
                "release directory contains zero artifacts: {}",
                root.display()
            ),
        });
    }

    Ok(collected.into_values().collect())
}

/// Recursive helper visiting `dir` beneath `root` while checking layout invariants.
fn walk_bundle_dir(
    root: &Path,
    dir: &Path,
    forbid_top_level_zip: bool,
    collected: &mut BTreeMap<String, ManifestFileEntry>,
) -> FabPackResult<()> {
    let entries = fs::read_dir(dir).map_err(|source| FabPackError::Io {
        context: "read release bundle directory",
        source,
    })?;

    let mut child_paths: Vec<PathBuf> = Vec::new();
    for entry_res in entries {
        let entry = entry_res.map_err(|source| FabPackError::Io {
            context: "iterate release bundle directory",
            source,
        })?;
        child_paths.push(entry.path());
    }
    child_paths.sort();

    let is_root = dir == root;
    for path in child_paths {
        let meta = fs::symlink_metadata(&path).map_err(|source| FabPackError::Io {
            context: "inspect release bundle entry",
            source,
        })?;
        if meta.file_type().is_symlink() {
            return Err(FabPackError::PackageLayoutViolation {
                reason: format!(
                    "symlink not allowed inside release bundle: {}",
                    path.display()
                ),
            });
        }
        if meta.file_type().is_dir() {
            walk_bundle_dir(root, &path, forbid_top_level_zip, collected)?;
            continue;
        }
        if !meta.file_type().is_file() {
            return Err(FabPackError::PackageLayoutViolation {
                reason: format!("non-regular file in release bundle: {}", path.display()),
            });
        }

        let rel = path
            .strip_prefix(root)
            .map_err(|_| FabPackError::PackageLayoutViolation {
                reason: format!(
                    "failed to compute relative path for `{}` under `{}`",
                    path.display(),
                    root.display()
                ),
            })?;
        let rel_posix = rel
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("/");

        if is_root && rel_posix == RELEASE_MANIFEST_FILENAME {
            continue;
        }

        if is_root
            && forbid_top_level_zip
            && path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("zip"))
        {
            return Err(FabPackError::PackageLayoutViolation {
                reason: format!(
                    "top-level ZIP `{rel_posix}` is forbidden; only the Gerber archive inside 01-pcb-pcba/ may be zipped"
                ),
            });
        }

        let (bytes, sha256) = sha256_hex_file(&path)?;
        if bytes == 0 {
            return Err(FabPackError::PackageLayoutViolation {
                reason: format!("zero-byte file detected in release bundle: {rel_posix}"),
            });
        }

        collected.insert(
            rel_posix.clone(),
            ManifestFileEntry {
                relpath: rel_posix,
                bytes,
                sha256,
            },
        );
    }

    Ok(())
}

/// Builds and atomically writes `release-manifest.json` at `root`, returning `(path, manifest)`.
pub fn write_release_manifest(
    root: &Path,
    bundle_kind: BundleKind,
    target: impl Into<String>,
    revision: impl Into<String>,
    release_mode: ReleaseMode,
    gates: GateSnapshot,
    forbid_top_level_zip: bool,
) -> FabPackResult<(PathBuf, ReleaseManifest)> {
    let files = collect_bundle_files(root, forbid_top_level_zip)?;
    let manifest = ReleaseManifest {
        schema_version: RELEASE_MANIFEST_SCHEMA_VERSION,
        bundle_kind,
        target: target.into(),
        revision: revision.into(),
        release_mode,
        gates,
        files,
    };

    let mut json_bytes =
        serde_json::to_vec_pretty(&manifest).map_err(|source| FabPackError::Serialization {
            context: "serialize release-manifest.json",
            source,
        })?;
    json_bytes.push(b'\n');

    let manifest_path = atomic_write_private(root, RELEASE_MANIFEST_FILENAME, &json_bytes)?;
    Ok((manifest_path, manifest))
}

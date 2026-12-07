//! Deterministic FIPS 180-4 SHA-256 hashing and `release-manifest.json` emission.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use owo_cad_fs::atomic_write_private;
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

/// FIPS 180-4 SHA-256 initial hash values.
const SHA256_INITIAL_STATE: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

/// FIPS 180-4 SHA-256 round constants `K[0..64]`.
const SHA256_ROUND_CONSTANTS: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

/// Streaming FIPS 180-4 SHA-256 hasher (zero external dependencies).
struct Sha256Hasher {
    /// Current 256-bit hash state.
    state: [u32; 8],
    /// Partial 64-byte block accumulator.
    buffer: [u8; 64],
    /// Number of valid bytes currently buffered in `buffer`.
    buffer_len: usize,
    /// Total message length absorbed in bytes.
    total_len: u64,
}

impl Sha256Hasher {
    /// Initializes a fresh SHA-256 hasher with standard FIPS 180-4 IVs.
    const fn new() -> Self {
        Self {
            state: SHA256_INITIAL_STATE,
            buffer: [0; 64],
            buffer_len: 0,
            total_len: 0,
        }
    }

    /// Absorbs `chunk` into the running SHA-256 state.
    fn update(&mut self, mut chunk: &[u8]) {
        self.total_len = self.total_len.wrapping_add(chunk.len() as u64);

        if self.buffer_len > 0 {
            let needed = 64 - self.buffer_len;
            let take = needed.min(chunk.len());
            self.buffer[self.buffer_len..self.buffer_len + take].copy_from_slice(&chunk[..take]);
            self.buffer_len += take;
            chunk = &chunk[take..];
            if self.buffer_len == 64 {
                let block = self.buffer;
                self.compress_block(&block);
                self.buffer_len = 0;
            }
        }

        let (full_blocks, remainder) = chunk.as_chunks::<64>();
        for block in full_blocks {
            self.compress_block(block);
        }
        if !remainder.is_empty() {
            self.buffer[..remainder.len()].copy_from_slice(remainder);
            self.buffer_len = remainder.len();
        }
    }

    /// Applies one FIPS 180-4 SHA-256 compression round to a 64-byte message block.
    fn compress_block(&mut self, block: &[u8; 64]) {
        let mut schedule = [0_u32; 64];
        for (idx, word_bytes) in block.as_chunks::<4>().0.iter().enumerate() {
            schedule[idx] = u32::from_be_bytes(*word_bytes);
        }
        for i in 16..64 {
            let s0 = schedule[i - 15].rotate_right(7)
                ^ schedule[i - 15].rotate_right(18)
                ^ (schedule[i - 15] >> 3);
            let s1 = schedule[i - 2].rotate_right(17)
                ^ schedule[i - 2].rotate_right(19)
                ^ (schedule[i - 2] >> 10);
            schedule[i] = schedule[i - 16]
                .wrapping_add(s0)
                .wrapping_add(schedule[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_ROUND_CONSTANTS[i])
                .wrapping_add(schedule[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        let deltas = [a, b, c, d, e, f, g, h];
        for (slot, delta) in self.state.iter_mut().zip(deltas) {
            *slot = slot.wrapping_add(delta);
        }
    }

    /// Finalizes padding and returns the 32-byte SHA-256 digest.
    fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.buffer[self.buffer_len] = 0x80;
        self.buffer_len += 1;

        if self.buffer_len > 56 {
            self.buffer[self.buffer_len..64].fill(0);
            let block = self.buffer;
            self.compress_block(&block);
            self.buffer.fill(0);
        } else {
            self.buffer[self.buffer_len..56].fill(0);
        }

        self.buffer[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let final_block = self.buffer;
        self.compress_block(&final_block);

        let mut digest = [0_u8; 32];
        for (chunk, word) in digest.as_chunks_mut::<4>().0.iter_mut().zip(self.state) {
            *chunk = word.to_be_bytes();
        }
        digest
    }
}

/// Computes a lowercase 64-character SHA-256 hex digest over `bytes`.
pub fn sha256_hex_bytes(bytes: &[u8]) -> String {
    let mut hasher = Sha256Hasher::new();
    hasher.update(bytes);
    encode_hex_lower(&hasher.finalize())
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

/// Formats a 32-byte digest as a lowercase 64-character hex string.
fn encode_hex_lower(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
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

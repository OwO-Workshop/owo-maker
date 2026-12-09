//! Security primitives for `owo-ctl/v1` daemon integration:
//! - Pure-Rust BLAKE3-256 (`blake3_hex`) for `(file, blake3)` echo suppression
//! - Deterministic canonical JSON + SHA-256 (`canonical_json_sha256`)
//! - Pillar 5 single-use `approval_token` verification (`ApprovalTokenStore`)
//! - `RULE-036` recursive JSON secret scanner (`scan_json_for_secrets`)

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File, OpenOptions};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use owo_cad_fs::{atomic_write_private, ensure_private_dir, read_bounded_private};
use owo_ctl::{AuditToken, is_valid_approval_id};
use owo_fab_pack::sha256_hex_bytes;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::IpcError;
use crate::peer::current_euid;
use crate::transport::{validate_path_hygiene, verify_private_dir};

/// Default Pillar 5 `approval_token` TTL in seconds (60 s per `owo-ctl/v1` spec).
pub const DEFAULT_APPROVAL_TOKEN_TTL_SECS: u64 = 60;

/// Maximum JSON byte size for a standalone on-disk `apr_*.json` token file.
const MAX_DISK_TOKEN_BYTES: usize = 8 * 1024;

// ============================================================================
// Pure-Rust BLAKE3-256 (standard single-output 32-byte digest)
// ============================================================================

const BLAKE3_IV: [u32; 8] = [
    0x6A09_E667,
    0xBB67_AE85,
    0x3C6E_F372,
    0xA54F_F53A,
    0x510E_527F,
    0x9B05_688C,
    0x1F83_D9AB,
    0x5BE0_CD19,
];

const BLAKE3_MSG_PERMUTATION: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

const BLAKE3_BLOCK_LEN: usize = 64;
const BLAKE3_CHUNK_LEN: usize = 1024;

const FLAG_CHUNK_START: u32 = 1 << 0;
const FLAG_CHUNK_END: u32 = 1 << 1;
const FLAG_PARENT: u32 = 1 << 2;
const FLAG_ROOT: u32 = 1 << 3;

#[inline]
#[allow(clippy::too_many_arguments)]
fn g(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(mx);
    state[d] = (state[d] ^ state[a]).rotate_right(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(12);
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(my);
    state[d] = (state[d] ^ state[a]).rotate_right(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(7);
}

#[inline]
fn round(state: &mut [u32; 16], m: &[u32; 16]) {
    g(state, 0, 4, 8, 12, m[0], m[1]);
    g(state, 1, 5, 9, 13, m[2], m[3]);
    g(state, 2, 6, 10, 14, m[4], m[5]);
    g(state, 3, 7, 11, 15, m[6], m[7]);
    g(state, 0, 5, 10, 15, m[8], m[9]);
    g(state, 1, 6, 11, 12, m[10], m[11]);
    g(state, 2, 7, 8, 13, m[12], m[13]);
    g(state, 3, 4, 9, 14, m[14], m[15]);
}

#[inline]
fn permute(m: &mut [u32; 16]) {
    let mut permuted = [0u32; 16];
    for i in 0..16 {
        permuted[i] = m[BLAKE3_MSG_PERMUTATION[i]];
    }
    *m = permuted;
}

fn compress(
    chaining_value: &[u32; 8],
    block_words: &[u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
) -> [u32; 16] {
    let mut state = [
        chaining_value[0],
        chaining_value[1],
        chaining_value[2],
        chaining_value[3],
        chaining_value[4],
        chaining_value[5],
        chaining_value[6],
        chaining_value[7],
        BLAKE3_IV[0],
        BLAKE3_IV[1],
        BLAKE3_IV[2],
        BLAKE3_IV[3],
        counter as u32,
        (counter >> 32) as u32,
        block_len,
        flags,
    ];
    let mut block = *block_words;

    round(&mut state, &block);
    permute(&mut block);
    round(&mut state, &block);
    permute(&mut block);
    round(&mut state, &block);
    permute(&mut block);
    round(&mut state, &block);
    permute(&mut block);
    round(&mut state, &block);
    permute(&mut block);
    round(&mut state, &block);
    permute(&mut block);
    round(&mut state, &block);

    for i in 0..8 {
        state[i] ^= state[i + 8];
        state[i + 8] ^= chaining_value[i];
    }
    state
}

fn first_8_words(out: [u32; 16]) -> [u32; 8] {
    [
        out[0], out[1], out[2], out[3], out[4], out[5], out[6], out[7],
    ]
}

fn words_from_little_endian_bytes(bytes: &[u8; BLAKE3_BLOCK_LEN]) -> [u32; 16] {
    let mut words = [0u32; 16];
    let (chunks, _) = bytes.as_chunks::<4>();
    for (dst, chunk) in words.iter_mut().zip(chunks) {
        *dst = u32::from_le_bytes(*chunk);
    }
    words
}

struct Blake3Output {
    input_chaining_value: [u32; 8],
    block_words: [u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
}

impl Blake3Output {
    fn chaining_value(&self) -> [u32; 8] {
        first_8_words(compress(
            &self.input_chaining_value,
            &self.block_words,
            self.counter,
            self.block_len,
            self.flags,
        ))
    }

    fn root_hash_bytes(&self) -> [u8; 32] {
        let words = first_8_words(compress(
            &self.input_chaining_value,
            &self.block_words,
            0,
            self.block_len,
            self.flags | FLAG_ROOT,
        ));
        let mut out = [0u8; 32];
        for (idx, word) in words.iter().enumerate() {
            out[idx * 4..idx * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }
        out
    }
}

struct ChunkState {
    chaining_value: [u32; 8],
    chunk_counter: u64,
    block: [u8; BLAKE3_BLOCK_LEN],
    block_len: u8,
    blocks_compressed: u8,
}

impl ChunkState {
    fn new(chunk_counter: u64) -> Self {
        Self {
            chaining_value: BLAKE3_IV,
            chunk_counter,
            block: [0u8; BLAKE3_BLOCK_LEN],
            block_len: 0,
            blocks_compressed: 0,
        }
    }

    fn len(&self) -> usize {
        BLAKE3_BLOCK_LEN * usize::from(self.blocks_compressed) + usize::from(self.block_len)
    }

    fn start_flag(&self) -> u32 {
        if self.blocks_compressed == 0 {
            FLAG_CHUNK_START
        } else {
            0
        }
    }

    fn update(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            if usize::from(self.block_len) == BLAKE3_BLOCK_LEN {
                let block_words = words_from_little_endian_bytes(&self.block);
                self.chaining_value = first_8_words(compress(
                    &self.chaining_value,
                    &block_words,
                    self.chunk_counter,
                    BLAKE3_BLOCK_LEN as u32,
                    self.start_flag(),
                ));
                self.blocks_compressed += 1;
                self.block = [0u8; BLAKE3_BLOCK_LEN];
                self.block_len = 0;
            }

            let want = BLAKE3_BLOCK_LEN - usize::from(self.block_len);
            let take = want.min(input.len());
            let start = usize::from(self.block_len);
            self.block[start..start + take].copy_from_slice(&input[..take]);
            self.block_len += take as u8;
            input = &input[take..];
        }
    }

    fn output(&self) -> Blake3Output {
        Blake3Output {
            input_chaining_value: self.chaining_value,
            block_words: words_from_little_endian_bytes(&self.block),
            counter: self.chunk_counter,
            block_len: u32::from(self.block_len),
            flags: self.start_flag() | FLAG_CHUNK_END,
        }
    }
}

fn parent_output(left_cv: [u32; 8], right_cv: [u32; 8]) -> Blake3Output {
    let mut block_words = [0u32; 16];
    block_words[..8].copy_from_slice(&left_cv);
    block_words[8..].copy_from_slice(&right_cv);
    Blake3Output {
        input_chaining_value: BLAKE3_IV,
        block_words,
        counter: 0,
        block_len: BLAKE3_BLOCK_LEN as u32,
        flags: FLAG_PARENT,
    }
}

/// Computes the standard BLAKE3-256 digest of `input` as 32 raw bytes.
#[must_use]
pub fn blake3_hash_bytes(mut input: &[u8]) -> [u8; 32] {
    let mut chunk_state = ChunkState::new(0);
    let mut cv_stack = [[0u32; 8]; 54];
    let mut cv_stack_len: usize = 0;

    while !input.is_empty() {
        if chunk_state.len() == BLAKE3_CHUNK_LEN {
            let mut new_cv = chunk_state.output().chaining_value();
            let mut total_chunks = chunk_state.chunk_counter + 1;
            while total_chunks & 1 == 0 {
                if cv_stack_len == 0 {
                    break;
                }
                cv_stack_len -= 1;
                let left = cv_stack[cv_stack_len];
                new_cv = parent_output(left, new_cv).chaining_value();
                total_chunks >>= 1;
            }
            if cv_stack_len < cv_stack.len() {
                cv_stack[cv_stack_len] = new_cv;
                cv_stack_len += 1;
            }
            chunk_state = ChunkState::new(chunk_state.chunk_counter + 1);
        }

        let want = BLAKE3_CHUNK_LEN - chunk_state.len();
        let take = want.min(input.len());
        chunk_state.update(&input[..take]);
        input = &input[take..];
    }

    let mut output = chunk_state.output();
    let mut parent_nodes_remaining = cv_stack_len;
    while parent_nodes_remaining > 0 {
        parent_nodes_remaining -= 1;
        output = parent_output(cv_stack[parent_nodes_remaining], output.chaining_value());
    }
    output.root_hash_bytes()
}

/// Computes the standard lowercase 64-character hex BLAKE3-256 digest of `input`.
#[must_use]
pub fn blake3_hex(input: &[u8]) -> String {
    bytes_to_lower_hex(&blake3_hash_bytes(input))
}

fn bytes_to_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[usize::from(b >> 4)] as char);
        out.push(HEX[usize::from(b & 0x0f)] as char);
    }
    out
}

// ============================================================================
// Canonical JSON + SHA-256
// ============================================================================

/// Serializes `value` into deterministic sorted-key compact JSON bytes.
pub fn canonical_json_bytes(value: &Value) -> Result<Vec<u8>, IpcError> {
    let normalized = sort_json_keys(value);
    serde_json::to_vec(&normalized).map_err(IpcError::Json)
}

/// Computes the lowercase 64-hex SHA-256 digest of deterministic sorted-key JSON for `value`.
pub fn canonical_json_sha256(value: &Value) -> Result<String, IpcError> {
    let bytes = canonical_json_bytes(value)?;
    Ok(sha256_hex_bytes(&bytes))
}

/// Computes the lowercase 64-hex SHA-256 digest of a 32-byte macOS `AuditToken`.
#[must_use]
pub fn audit_token_sha256(audit_token: &AuditToken) -> String {
    let mut raw = [0u8; 32];
    for (idx, word) in audit_token.iter().enumerate() {
        raw[idx * 4..idx * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
    sha256_hex_bytes(&raw)
}

fn sort_json_keys(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let sorted: BTreeMap<&String, Value> =
                map.iter().map(|(k, v)| (k, sort_json_keys(v))).collect();
            let mut out = serde_json::Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k.clone(), v);
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(sort_json_keys).collect()),
        other => other.clone(),
    }
}

// ============================================================================
// Pillar 5 single-use `approval_token` verification
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ApprovalTokenRecord {
    token: String,
    command: String,
    args_sha256: String,
    caller_audit_sha256: String,
    expires_at_unix: u64,
    consumed: bool,
}

/// RAII exclusive `flock(LOCK_EX)` guard on the approvals token lockfile.
struct TokenLockGuard(File);

impl Drop for TokenLockGuard {
    fn drop(&mut self) {
        // SAFETY: `self.0` is a valid open file descriptor owned by this guard.
        unsafe {
            libc::flock(self.0.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

/// Verifies and consumes single-use Pillar 5 `approval_token`s (`apr_<16..64 hex>`) bound to
/// `(command, sha256(canonical_args), sha256(caller_audit_token))` with bounded TTL and optional
/// standalone on-disk `approvals/apr_*.json` fallback.
#[derive(Debug)]
pub struct ApprovalTokenStore {
    ttl: Duration,
    approvals_dir: Option<PathBuf>,
    tokens: Mutex<HashMap<String, ApprovalTokenRecord>>,
}

impl Default for ApprovalTokenStore {
    fn default() -> Self {
        Self::new(Duration::from_secs(DEFAULT_APPROVAL_TOKEN_TTL_SECS), None)
    }
}

impl ApprovalTokenStore {
    /// Creates a new [`ApprovalTokenStore`] with explicit TTL and optional on-disk `approvals_dir`.
    #[must_use]
    pub fn new(ttl: Duration, approvals_dir: Option<PathBuf>) -> Self {
        Self {
            ttl,
            approvals_dir,
            tokens: Mutex::new(HashMap::new()),
        }
    }

    /// Mints a fresh CSPRNG single-use `apr_<32 hex>` token bound to `command`, `args`,
    /// and `caller_audit_token` with this store's TTL.
    pub fn mint(
        &self,
        command: &str,
        args: &Value,
        caller_audit_token: &AuditToken,
    ) -> Result<String, IpcError> {
        let mut raw = [0u8; 16];
        getrandom::fill(&mut raw)
            .map_err(|err| IpcError::Approval(format!("CSPRNG approval_token failed: {err}")))?;
        let token = format!("apr_{}", bytes_to_lower_hex(&raw));
        let args_sha256 = canonical_json_sha256(args)?;
        let caller_audit_sha256 = audit_token_sha256(caller_audit_token);
        let now = now_unix_secs();
        let expires_at_unix = now.saturating_add(self.ttl.as_secs().max(1));

        let record = ApprovalTokenRecord {
            token: token.clone(),
            command: command.to_owned(),
            args_sha256,
            caller_audit_sha256,
            expires_at_unix,
            consumed: false,
        };

        let mut guard = self.tokens.lock().map_err(|_| IpcError::LockPoisoned)?;
        guard.retain(|_, rec| !rec.consumed && now < rec.expires_at_unix);
        guard.insert(token.clone(), record);
        Ok(token)
    }

    /// Stages a standalone on-disk `approvals/<token>.json` record (for testing or CLI fallback).
    pub fn write_disk_token(
        &self,
        command: &str,
        args: &Value,
        caller_audit_token: &AuditToken,
    ) -> Result<String, IpcError> {
        let Some(ref dir) = self.approvals_dir else {
            return Err(IpcError::Approval(
                "approvals_dir is not configured for on-disk approval tokens".to_owned(),
            ));
        };
        validate_path_hygiene(dir, "approvals_dir")?;
        ensure_private_dir(dir)
            .map_err(|err| IpcError::Approval(format!("failed ensuring approvals_dir: {err}")))?;
        verify_private_dir(dir)?;

        let mut raw = [0u8; 16];
        getrandom::fill(&mut raw)
            .map_err(|err| IpcError::Approval(format!("CSPRNG approval_token failed: {err}")))?;
        let token = format!("apr_{}", bytes_to_lower_hex(&raw));
        let args_sha256 = canonical_json_sha256(args)?;
        let caller_audit_sha256 = audit_token_sha256(caller_audit_token);
        let now = now_unix_secs();
        let expires_at_unix = now.saturating_add(self.ttl.as_secs().max(1));

        let record = ApprovalTokenRecord {
            token: token.clone(),
            command: command.to_owned(),
            args_sha256,
            caller_audit_sha256,
            expires_at_unix,
            consumed: false,
        };

        let _lock = acquire_token_lock(dir)?;
        let filename = format!("{token}.json");
        let bytes = serde_json::to_vec_pretty(&record)?;
        atomic_write_private(dir, &filename, &bytes)
            .map_err(|err| IpcError::Approval(format!("failed writing approval token: {err}")))?;
        Ok(token)
    }

    /// Verifies and atomically consumes `token` for `(command, args, caller_audit_token)`.
    ///
    /// Fails closed on invalid format, unknown token, expiry, replay, or any binding mismatch.
    pub fn verify_and_consume(
        &self,
        token: &str,
        command: &str,
        args: &Value,
        caller_audit_token: &AuditToken,
    ) -> Result<(), String> {
        self.verify_and_consume_at(token, command, args, caller_audit_token, now_unix_secs())
    }

    /// Testable variant of [`Self::verify_and_consume`] with injectable UNIX timestamp.
    pub fn verify_and_consume_at(
        &self,
        token: &str,
        command: &str,
        args: &Value,
        caller_audit_token: &AuditToken,
        now_unix: u64,
    ) -> Result<(), String> {
        if !is_valid_approval_id(token) {
            return Err("invalid approval_token format".to_owned());
        }
        let expected_args_sha = canonical_json_sha256(args)
            .map_err(|err| format!("failed canonicalizing arguments: {err}"))?;
        let expected_caller_sha = audit_token_sha256(caller_audit_token);

        let mut guard = self
            .tokens
            .lock()
            .map_err(|_| "approval token store lock poisoned".to_owned())?;
        if let Some(rec) = guard.get_mut(token) {
            return validate_and_mark_consumed(
                rec,
                command,
                &expected_args_sha,
                &expected_caller_sha,
                now_unix,
            );
        }
        drop(guard);

        let Some(ref dir) = self.approvals_dir else {
            return Err("unknown approval_token".to_owned());
        };
        self.verify_and_consume_on_disk(
            dir,
            token,
            command,
            &expected_args_sha,
            &expected_caller_sha,
            now_unix,
        )
    }

    fn verify_and_consume_on_disk(
        &self,
        dir: &Path,
        token: &str,
        command: &str,
        expected_args_sha: &str,
        expected_caller_sha: &str,
        now_unix: u64,
    ) -> Result<(), String> {
        validate_path_hygiene(dir, "approvals_dir").map_err(|e| e.to_string())?;
        if !dir.exists() {
            return Err("unknown approval_token".to_owned());
        }
        verify_private_dir(dir).map_err(|e| e.to_string())?;
        let _lock = acquire_token_lock(dir).map_err(|e| e.to_string())?;

        let filename = format!("{token}.json");
        let path = dir.join(&filename);
        let meta = fs::symlink_metadata(&path).map_err(|_| "unknown approval_token".to_owned())?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err("approval_token file failed non-symlink regular-file check".to_owned());
        }
        let mode = meta.mode() & 0o7777;
        if meta.uid() != current_euid() || (mode & 0o7177) != 0 {
            return Err("approval_token file failed 0600 ownership/mode check".to_owned());
        }

        let raw = read_bounded_private(dir, Path::new(&filename), MAX_DISK_TOKEN_BYTES as u64)
            .map_err(|err| format!("failed reading approval_token file: {err}"))?;
        let mut record: ApprovalTokenRecord = serde_json::from_slice(&raw)
            .map_err(|_| "malformed approval_token record".to_owned())?;
        if record.token != token {
            return Err("approval_token filename mismatch".to_owned());
        }
        validate_and_mark_consumed(
            &mut record,
            command,
            expected_args_sha,
            expected_caller_sha,
            now_unix,
        )?;
        let updated = serde_json::to_vec_pretty(&record)
            .map_err(|err| format!("failed serializing consumed approval_token: {err}"))?;
        atomic_write_private(dir, &filename, &updated)
            .map_err(|err| format!("failed persisting consumed approval_token: {err}"))?;
        Ok(())
    }
}

fn validate_and_mark_consumed(
    rec: &mut ApprovalTokenRecord,
    command: &str,
    expected_args_sha: &str,
    expected_caller_sha: &str,
    now_unix: u64,
) -> Result<(), String> {
    if rec.consumed {
        return Err("approval_token already consumed (replay rejected)".to_owned());
    }
    if now_unix >= rec.expires_at_unix {
        return Err("approval_token expired".to_owned());
    }
    if rec.command != command {
        return Err("approval_token command binding mismatch".to_owned());
    }
    if rec.args_sha256 != expected_args_sha {
        return Err("approval_token arguments hash mismatch".to_owned());
    }
    if rec.caller_audit_sha256 != expected_caller_sha {
        return Err("approval_token caller audit token mismatch".to_owned());
    }
    rec.consumed = true;
    Ok(())
}

fn acquire_token_lock(dir: &Path) -> Result<TokenLockGuard, IpcError> {
    let lock_path = dir.join(".tokens.lock");
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&lock_path)
        .map_err(|source| IpcError::Io {
            path: lock_path.clone(),
            source,
        })?;
    // SAFETY: `file` is a valid open file descriptor owned by this process.
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
    if rc != 0 {
        return Err(IpcError::Io {
            path: lock_path,
            source: std::io::Error::last_os_error(),
        });
    }
    Ok(TokenLockGuard(file))
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ============================================================================
// RULE-036 Recursive JSON Secret Scanner
// ============================================================================

/// Recursively scans JSON keys and string values for embedded credentials or secret material
/// (`RULE-036`). Returns a safe, non-echoing diagnostic string on detection.
///
/// Explicitly avoids false positives on `apr_<hex>` approval tokens, `ses_<hex>` session IDs,
/// and 64-character `sha256`/`blake3` hex digests.
pub fn scan_json_for_secrets(value: &Value) -> Result<(), String> {
    scan_value(value, 0)
}

const MAX_SCAN_DEPTH: usize = 64;

fn scan_value(value: &Value, depth: usize) -> Result<(), String> {
    if depth > MAX_SCAN_DEPTH {
        return Err("secret scan aborted: JSON depth limit exceeded".to_owned());
    }
    match value {
        Value::String(s) => scan_string_value(s),
        Value::Array(items) => {
            for item in items {
                scan_value(item, depth + 1)?;
            }
            Ok(())
        }
        Value::Object(map) => {
            for (key, val) in map {
                scan_string_value(key)?;
                if is_sensitive_key_name(key)
                    && let Value::String(s) = val
                    && !s.trim().is_empty()
                    && !is_safe_protocol_identifier(s)
                {
                    return Err(format!(
                        "RULE-036 secret rejected: sensitive key '{key}' contains a non-empty value"
                    ));
                }
                scan_value(val, depth + 1)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn is_safe_protocol_identifier(s: &str) -> bool {
    let trimmed = s.trim();
    if is_valid_approval_id(trimmed) {
        return true;
    }
    if let Some(hex) = trimmed.strip_prefix("ses_")
        && (16..=64).contains(&hex.len())
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return true;
    }
    trimmed.len() == 64
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_sensitive_key_name(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "approval_token" | "session_id" | "sha256" | "blake3" | "args_sha256"
    ) {
        return false;
    }
    matches!(
        lower.as_str(),
        "password"
            | "passwd"
            | "secret"
            | "api_key"
            | "apikey"
            | "access_code"
            | "private_key"
            | "authorization"
            | "auth_token"
            | "client_secret"
            | "bearer_token"
            | "access_token"
            | "refresh_token"
    ) || lower.ends_with("_password")
        || lower.ends_with("_secret")
        || lower.ends_with("_api_key")
        || lower.ends_with("_private_key")
}

fn scan_string_value(s: &str) -> Result<(), String> {
    if s.is_empty() || is_safe_protocol_identifier(s) {
        return Ok(());
    }

    // PEM private key blocks.
    if s.contains("-----BEGIN ") && s.contains("PRIVATE KEY-----") {
        return Err("RULE-036 secret rejected: PEM private key material detected".to_owned());
    }

    // GitHub personal/OAuth/fine-grained tokens.
    for prefix in ["ghp_", "gho_", "ghu_", "ghs_", "github_pat_"] {
        if has_token_after_prefix(s, prefix, 16) {
            return Err("RULE-036 secret rejected: GitHub token pattern detected".to_owned());
        }
    }

    // Anthropic / OpenAI API keys.
    if has_token_after_prefix(s, "sk-ant-", 12) || has_token_after_prefix(s, "sk-", 16) {
        return Err("RULE-036 secret rejected: API key pattern detected".to_owned());
    }

    // Stripe live keys.
    if has_token_after_prefix(s, "sk_live_", 12) || has_token_after_prefix(s, "rk_live_", 12) {
        return Err("RULE-036 secret rejected: Stripe key pattern detected".to_owned());
    }

    // Slack tokens (xoxb-, xoxa-, xoxp-, xoxr-, xoxs-).
    for prefix in ["xoxb-", "xoxa-", "xoxp-", "xoxr-", "xoxs-"] {
        if has_token_after_prefix(s, prefix, 10) {
            return Err("RULE-036 secret rejected: Slack token pattern detected".to_owned());
        }
    }

    // Google API keys.
    if has_token_after_prefix(s, "AIza", 16) {
        return Err("RULE-036 secret rejected: Google API key pattern detected".to_owned());
    }

    // AWS access key IDs (AKIA / ASIA + 16 uppercase alphanumeric chars).
    if contains_aws_key_id(s) {
        return Err("RULE-036 secret rejected: AWS access key pattern detected".to_owned());
    }

    // Authorization header tokens (`Bearer <token>` / `Basic <base64(user:pass)>`), case-insensitive.
    if contains_bearer_token(s) || contains_basic_auth_token(s) {
        return Err("RULE-036 secret rejected: authorization header token detected".to_owned());
    }

    // JWTs (`eyJ<b64>.<b64>.<b64>`).
    if contains_jwt(s) {
        return Err("RULE-036 secret rejected: JWT token pattern detected".to_owned());
    }

    Ok(())
}

fn has_left_boundary(haystack: &str, byte_pos: usize) -> bool {
    if byte_pos == 0 {
        return true;
    }
    let prev = haystack.as_bytes()[byte_pos - 1];
    !(prev.is_ascii_alphanumeric() || prev == b'_')
}

fn has_token_after_prefix(haystack: &str, prefix: &str, min_tail_len: usize) -> bool {
    let mut offset = 0;
    while let Some(rel) = haystack[offset..].find(prefix) {
        let pos = offset + rel;
        if has_left_boundary(haystack, pos) {
            let after = &haystack[pos + prefix.len()..];
            let count = after
                .bytes()
                .take_while(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                .count();
            if count >= min_tail_len {
                return true;
            }
        }
        offset = pos + prefix.len();
    }
    false
}

fn contains_aws_key_id(haystack: &str) -> bool {
    for prefix in ["AKIA", "ASIA"] {
        let mut offset = 0;
        while let Some(rel) = haystack[offset..].find(prefix) {
            let pos = offset + rel;
            if has_left_boundary(haystack, pos) {
                let after = &haystack[pos + prefix.len()..];
                let bytes = after.as_bytes();
                if bytes.len() >= 16
                    && bytes[..16]
                        .iter()
                        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
                {
                    return true;
                }
            }
            offset = pos + prefix.len();
        }
    }
    false
}

fn contains_bearer_token(haystack: &str) -> bool {
    let lower = haystack.to_ascii_lowercase();
    let scheme = "bearer ";
    let mut offset = 0;
    while let Some(rel) = lower[offset..].find(scheme) {
        let pos = offset + rel;
        if has_left_boundary(&lower, pos) {
            let after = &haystack[pos + scheme.len()..];
            let count = after
                .bytes()
                .take_while(|&b| !b.is_ascii_whitespace())
                .count();
            if count >= 8 {
                return true;
            }
        }
        offset = pos + scheme.len();
    }
    false
}

fn contains_basic_auth_token(haystack: &str) -> bool {
    let lower = haystack.to_ascii_lowercase();
    let scheme = "basic ";
    let mut offset = 0;
    while let Some(rel) = lower[offset..].find(scheme) {
        let pos = offset + rel;
        if has_left_boundary(&lower, pos) {
            let after = &haystack[pos + scheme.len()..];
            let token_len = after
                .bytes()
                .take_while(|&b| !b.is_ascii_whitespace())
                .count();
            let token = &after[..token_len];
            if is_basic_auth_base64(token) {
                return true;
            }
        }
        offset = pos + scheme.len();
    }
    false
}

/// Validates RFC 7617 HTTP Basic base64 credentials (`>= 8` chars, valid base64 syntax, and
/// decodes to UTF-8 containing `:`) so plain-English phrases like `"Basic geometry"` never trigger.
fn is_basic_auth_base64(token: &str) -> bool {
    let bytes = token.as_bytes();
    if bytes.len() < 8 || !bytes.len().is_multiple_of(4) {
        return false;
    }
    let mut decoded = Vec::with_capacity((bytes.len() / 4) * 3);
    let (chunks, _) = bytes.as_chunks::<4>();
    for (idx, chunk) in chunks.iter().enumerate() {
        let is_last = idx + 1 == chunks.len();
        let mut vals = [0u8; 4];
        let mut pad = 0usize;
        for (i, &b) in chunk.iter().enumerate() {
            if b == b'=' {
                if !is_last || i < 2 {
                    return false;
                }
                pad += 1;
                vals[i] = 0;
            } else {
                if pad > 0 {
                    return false;
                }
                let Some(v) = b64_val(b) else {
                    return false;
                };
                vals[i] = v;
            }
        }
        decoded.push((vals[0] << 2) | (vals[1] >> 4));
        if pad < 2 {
            decoded.push((vals[1] << 4) | (vals[2] >> 2));
        }
        if pad == 0 {
            decoded.push((vals[2] << 6) | vals[3]);
        }
    }
    std::str::from_utf8(&decoded).is_ok_and(|s| s.contains(':'))
}

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn contains_jwt(haystack: &str) -> bool {
    let mut offset = 0;
    while let Some(rel) = haystack[offset..].find("eyJ") {
        let pos = offset + rel;
        if has_left_boundary(haystack, pos) {
            let candidate = &haystack[pos..];
            let token_len = candidate
                .bytes()
                .take_while(|&b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
                .count();
            let token = &candidate[..token_len];
            let mut parts = token.split('.');
            if let (Some(h), Some(p), Some(sig), None) =
                (parts.next(), parts.next(), parts.next(), parts.next())
                && h.len() >= 6
                && p.len() >= 6
                && sig.len() >= 6
            {
                return true;
            }
        }
        offset = pos + 3;
    }
    false
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn blake3_matches_official_test_vectors() {
        assert_eq!(
            blake3_hex(b""),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        );
        let one: Vec<u8> = (0..1).map(|i| (i % 251) as u8).collect();
        assert_eq!(
            blake3_hex(&one),
            "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213"
        );
        let three: Vec<u8> = (0..3).map(|i| (i % 251) as u8).collect();
        assert_eq!(
            blake3_hex(&three),
            "e1be4d7a8ab5560aa4199eea339849ba8e293d55ca0a81006726d184519e647f"
        );
        let chunk_1024: Vec<u8> = (0..1024).map(|i| (i % 251) as u8).collect();
        assert_eq!(
            blake3_hex(&chunk_1024),
            "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7"
        );
        let chunk_1025: Vec<u8> = (0..1025).map(|i| (i % 251) as u8).collect();
        assert_eq!(
            blake3_hex(&chunk_1025),
            "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444"
        );
        let two_chunks: Vec<u8> = (0..2048).map(|i| (i % 251) as u8).collect();
        assert_eq!(
            blake3_hex(&two_chunks),
            "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a"
        );
    }

    #[test]
    fn canonical_json_sha256_is_key_order_independent() {
        let a = json!({"b": 1, "a": {"y": true, "x": [3, 2, 1]}});
        let b = json!({"a": {"x": [3, 2, 1], "y": true}, "b": 1});
        let ha = canonical_json_sha256(&a);
        let hb = canonical_json_sha256(&b);
        assert!(ha.is_ok());
        assert_eq!(ha.ok(), hb.ok());
    }

    #[test]
    fn approval_token_store_enforces_binding_ttl_and_single_use() -> Result<(), String> {
        let store = ApprovalTokenStore::new(Duration::from_secs(60), None);
        let args = json!({"target": "terminal", "output_dir": "out"});
        let caller: AuditToken = [1, 2, 3, 4, 5, 6, 7, 8];
        let other_caller: AuditToken = [9, 2, 3, 4, 5, 6, 7, 8];

        let token = store
            .mint("maker.mcad_build", &args, &caller)
            .map_err(|err| format!("mint failed: {err}"))?;
        assert!(is_valid_approval_id(&token));

        // Mismatched command, args, caller, and expired all fail closed.
        assert!(
            store
                .verify_and_consume(&token, "maker.ecad_route", &args, &caller)
                .is_err()
        );
        assert!(
            store
                .verify_and_consume(
                    &token,
                    "maker.mcad_build",
                    &json!({"target": "pad"}),
                    &caller
                )
                .is_err()
        );
        assert!(
            store
                .verify_and_consume(&token, "maker.mcad_build", &args, &other_caller)
                .is_err()
        );
        assert!(
            store
                .verify_and_consume_at(&token, "maker.mcad_build", &args, &caller, u64::MAX)
                .is_err()
        );

        // First valid consumption succeeds; replay fails closed.
        assert!(
            store
                .verify_and_consume(&token, "maker.mcad_build", &args, &caller)
                .is_ok()
        );
        assert!(
            store
                .verify_and_consume(&token, "maker.mcad_build", &args, &caller)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn secret_scanner_blocks_secrets_without_echoing_and_allows_protocol_ids() {
        let safe = json!({
            "approval_token": "apr_0123456789abcdef0123456789abcdef",
            "session_id": "ses_0123456789abcdef0123456789abcdef",
            "blake3": "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
            "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "gerber": "mask-bottom-copper-2026.gbr",
            "step": "desk-enclosure-rev01.step",
            "description": "Basic geometry checks passed"
        });
        assert!(scan_json_for_secrets(&safe).is_ok());

        let gh = ["ghp", "1234567890abcdef1234567890abcdef"].join("_");
        let err = scan_json_for_secrets(&json!({"note": gh}));
        assert!(err.is_err());
        if let Err(msg) = err {
            assert!(!msg.contains(&gh));
        }

        // Secret embedded in a JSON object key must also be rejected.
        let mut key_secret = serde_json::Map::new();
        key_secret.insert(gh.clone(), Value::Bool(true));
        assert!(scan_json_for_secrets(&Value::Object(key_secret)).is_err());

        // Case-insensitive Bearer and valid RFC 7617 Basic auth must be rejected.
        assert!(scan_json_for_secrets(&json!({"note": "bearer supersecrettoken123"})).is_err());
        assert!(scan_json_for_secrets(&json!({"note": "basic dXNlcjpwYXNz"})).is_err());

        let aws = "AKIA1234567890ABCDEF";
        let ant = ["sk", "ant", "1234567890abcdef"].join("-");
        let pem = format!(
            "-----BEGIN {} {}-----\nabc\n-----END {} {}-----",
            "RSA", "PRIVATE KEY", "RSA", "PRIVATE KEY"
        );
        assert!(scan_json_for_secrets(&json!({"note": aws})).is_err());
        assert!(scan_json_for_secrets(&json!({"note": ant})).is_err());
        assert!(scan_json_for_secrets(&json!({"note": pem})).is_err());
        assert!(scan_json_for_secrets(&json!({"note": "Bearer supersecrettoken123"})).is_err());
        assert!(
            scan_json_for_secrets(
                &json!({"note": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.abcdef123456"})
            )
            .is_err()
        );
        assert!(
            scan_json_for_secrets(&json!({"api_key": "not-a-prefix-but-sensitive-key"})).is_err()
        );
    }
}

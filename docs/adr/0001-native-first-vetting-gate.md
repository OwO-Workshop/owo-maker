# ADR-0001: Native-First Vetting Gate & Structural Ratchet

- **Status:** Accepted
- **Date:** 2026-12-10
- **Scope:** `OwO-Workshop/owo-maker` (`crates/`, `scripts/`, `.github/workflows/ci.yml`)

## Context

`owo-maker` ships a zero-network, single-host Rust workspace (`crates/*`) for CAD/EDA/MCAD orchestration, KiCad compilation, routing, fab packaging, and local IPC. Over rapid feature delivery through `v0.3.0`, four forms of structural debt accumulated:

1. **God-files (> 2,000 LOC):** Five production Rust files exceeded 2,000 lines (`owo-maker-ipc/src/service.rs`, `owo-cad-core/src/connectivity.rs`, `owo-cad-core/src/ir.rs`, `owo-maker-ipc/src/ctl_daemon.rs`, `owo-cad-mcp/src/backend.rs`), slowing review and increasing merge friction.
2. **Duplicated cryptographic primitives:** Three independent FIPS 180-4 SHA-256 implementations existed across `owo-route`, `owo-fab-pack`, and `owo-kicad-compiler`.
3. **Scattered POSIX `unsafe` FFI:** Low-level `openat(..., O_NOFOLLOW)`, `geteuid()`, and `flock()` calls were duplicated across `owo-maker-config` and four modules in `owo-maker-ipc` instead of living in a single audited `owo-cad-fs` boundary.
4. **Silent error drops:** Bounded-channel `let _ = tx.try_send(...)` calls in `ctl_daemon.rs` silently discarded backpressure and disconnect errors, and `owo-kicad-compiler/src/ops.rs` mapped `None` exit codes (signal termination) to `0`.

## Decision

1. **Native-first vetting gate:** Every new dependency, `unsafe` block, cryptographic primitive, or cross-crate FFI wrapper must prefer standard library or existing workspace primitives (`owo-cad-fs`) before introducing new `unsafe` code or third-party crates.
2. **Single-owner primitives:**
   - All POSIX filesystem/security `unsafe` helpers (`open_file_nofollow`, `current_euid`, `FileLockGuard`) and the canonical SHA-256 implementation live in `owo-cad-fs`.
   - New `unsafe` code outside `unsafe_file_allowlist` fails CI immediately.
3. **Monotonic ratchet in CI:** `scripts/check-override-ratchet.py` enforces numeric ceilings pinned in `scripts/override-ceiling.json` on every pull request and push to `main`:
   - `max_god_files_gt_2000_loc`
   - `max_duplicate_sha256_impls`
   - `max_unsafe_blocks` + `unsafe_file_allowlist`
   - `max_silent_try_send_drops`
4. **Ratchet-down policy:** Ceilings may only move downward as de-bloat waves land. Raising a ceiling requires an explicit ADR amendment with justification.

## Consequences

- Regressions in file bloat, `unsafe` sprawl, duplicated SHA-256 logic, or silent `try_send` drops are caught automatically in CI before merge.
- Comments and string literals are stripped before scanning so documentation and diagnostics never trigger false positives.
- Each de-bloat wave ratchets `scripts/override-ceiling.json` down in the same PR that removes the debt.

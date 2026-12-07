# `owo-cad-fs`

Fail-closed filesystem staging, path hygiene, and isolated process-group subprocess execution primitives for `hardware/cad-mcp/` (`ADR-0015`).

## Responsibilities

- Enforce Apple Silicon macOS (`aarch64-apple-darwin`) compile target.
- Resolve and validate the CAD staging root (`OWO_CAD_TMPDIR` -> `OWO_TMP_DIR` -> `RUNNER_TEMP` -> `<workspace_root>/.owo-cad-tmp`), rejecting `/tmp`, `/private/tmp`, relative env paths, `..` traversal, symlinks, and `0o022` group/world-writable directories.
- Provide `0o700` RAII temporary directories (`StagedTempDir`) and `0o600` `O_NOFOLLOW` atomic staging files (`StagedPrivateFile`, `atomic_write_private`) with CSPRNG 128-bit hex names and APFS directory `sync_all()`.
- Validate confined subpaths (`validate_safe_subpath`) and perform race-free `openat` + `O_NOFOLLOW` + `O_NONBLOCK` bounded reads (`read_bounded_private`).
- Run local CAD/ECAD/Blender CLI tools inside isolated POSIX process groups (`run_isolated_process`) with `env_clear()`, explicit allowlist, bounded `stdout`/`stderr`, and `SIGTERM` -> `SIGKILL` process-group termination on timeout.

## Seams

- **Environment lookup seam:** `resolve_staging_root_with_env` injects an `FnMut(&str) -> Option<OsString>` lookup so tests verify every precedence and rejection rule deterministically in parallel without mutating process env vars.
- **Filesystem & OS seam:** POSIX `openat`, `O_NOFOLLOW`, `fstat`, `fchmod`, `getrandom`, `setpgid`, and `kill(-pgid, ...)` executed on `aarch64-apple-darwin` with isolated per-test fixture roots under `CARGO_TARGET_TMPDIR`.

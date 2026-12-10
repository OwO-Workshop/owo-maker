#!/usr/bin/env python3
"""ADR-0001 native-first vetting & structural ratchet gate for OwO Maker.

Enforces the four ceilings pinned in `scripts/override-ceiling.json`:
1. God-files (> `god_file_loc_threshold` LOC) across `crates/**/*.rs`.
2. Duplicate SHA-256 implementations across `crates/*/src/**/*.rs`.
3. Production `unsafe` keyword count and file allowlist across `crates/*/src/**/*.rs`.
4. Silent `let _ = ...try_send(` drops across `crates/*/src/**/*.rs`.

Strips Rust comments, string literals, and char literals before scanning so
doc comments and error strings never false-positive.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys

UNSAFE_KW_RE = re.compile(r"\bunsafe\b")
# First SHA-256 round constant K[0] (distinct from BLAKE3 which shares IV 0x6a09e667).
SHA256_K0_RE = re.compile(r"\b0x428a_?2f98\b", re.IGNORECASE)
SILENT_TRY_SEND_RE = re.compile(r"\blet\s+_\s*=\s*[^;\n]*\.try_send\s*\(")


def is_ident_char(ch: str) -> bool:
    """Returns True for ASCII/Unicode identifier characters or underscore."""
    return ch.isalnum() or ch == "_"


def strip_rust_comments_and_strings(source: str) -> str:
    """Replaces Rust comments, string literals, and char literals with spaces while preserving line numbers."""
    n = len(source)
    i = 0
    out: list[str] = []

    if source.startswith("#!") and not source.startswith("#!["):
        newline = source.find("\n")
        if newline == -1:
            return ""
        out.append(" " * newline)
        out.append("\n")
        i = newline + 1

    while i < n:
        ch = source[i]

        # Raw string literals: r"...", r#"..."#, br#"..."#, cr#"..."#.
        if ch in ("r", "b", "c") and (i == 0 or not is_ident_char(source[i - 1])):
            j = i
            if ch in ("b", "c") and j + 1 < n and source[j + 1] == "r":
                j += 1
            if source[j] == "r":
                k = j + 1
                while k < n and source[k] == "#":
                    k += 1
                if k < n and source[k] == '"':
                    end_seq = '"' + "#" * (k - (j + 1))
                    i = k + 1
                    out.append(" ")
                    while i < n:
                        if source.startswith(end_seq, i):
                            i += len(end_seq)
                            break
                        if source[i] == "\n":
                            out.append("\n")
                        i += 1
                    continue

        # Byte or C string literals: b"...", c"...".
        if (
            ch in ("b", "c")
            and i + 1 < n
            and source[i + 1] == '"'
            and (i == 0 or not is_ident_char(source[i - 1]))
        ):
            i += 2
            out.append(" ")
            while i < n:
                if source[i] == "\\":
                    if i + 1 < n and source[i + 1] == "\n":
                        out.append("\n")
                    i += 2
                    continue
                if source[i] == "\n":
                    out.append("\n")
                if source[i] == '"':
                    i += 1
                    break
                i += 1
            continue

        # Normal string literals: "...".
        if ch == '"':
            i += 1
            out.append(" ")
            while i < n:
                if source[i] == "\\":
                    if i + 1 < n and source[i + 1] == "\n":
                        out.append("\n")
                    i += 2
                    continue
                if source[i] == "\n":
                    out.append("\n")
                if source[i] == '"':
                    i += 1
                    break
                i += 1
            continue

        # Char and byte-char literals ('x', '\n', '"', b'x') vs lifetimes ('a).
        if ch == "'" or (
            ch == "b"
            and i + 1 < n
            and source[i + 1] == "'"
            and (i == 0 or not is_ident_char(source[i - 1]))
        ):
            quote_idx = i + 1 if ch == "b" else i
            if quote_idx + 2 < n and source[quote_idx + 1] == "\\":
                k = quote_idx + 3
                while k < n and source[k] not in ("'", "\n"):
                    k += 1
                if k < n and source[k] == "'":
                    out.append(" ")
                    i = k + 1
                    continue
            elif (
                quote_idx + 2 < n
                and source[quote_idx + 2] == "'"
                and source[quote_idx + 1] != "\n"
            ):
                out.append(" ")
                i = quote_idx + 3
                continue
            out.append(ch)
            i += 1
            continue

        # Line comments: //, ///, //!, ////.
        if ch == "/" and i + 1 < n and source[i + 1] == "/":
            while i < n and source[i] != "\n":
                i += 1
            continue

        # Nested block comments: /* ... */, /** ... */, /*! ... */.
        if ch == "/" and i + 1 < n and source[i + 1] == "*":
            depth = 1
            i += 2
            out.append(" ")
            while i < n and depth > 0:
                if source[i] == "/" and i + 1 < n and source[i + 1] == "*":
                    depth += 1
                    i += 2
                elif source[i] == "*" and i + 1 < n and source[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    if source[i] == "\n":
                        out.append("\n")
                    i += 1
            continue

        out.append(ch)
        i += 1

    return "".join(out)


def is_src_file(rel_path: str) -> bool:
    """Returns True if `rel_path` is inside a crate's `src/` tree."""
    parts = pathlib.PurePosixPath(rel_path).parts
    return len(parts) >= 4 and parts[0] == "crates" and parts[2] == "src"


def count_unsafe_keywords(stripped: str) -> list[int]:
    """Returns 1-based line numbers of `unsafe` tokens in stripped Rust source."""
    lines: list[int] = []
    for line_no, line in enumerate(stripped.splitlines(), start=1):
        for _ in UNSAFE_KW_RE.finditer(line):
            lines.append(line_no)
    return lines


def find_silent_try_send_drops(stripped: str) -> list[int]:
    """Returns 1-based line numbers of `let _ = ...try_send(` statements."""
    lines: list[int] = []
    for line_no, line in enumerate(stripped.splitlines(), start=1):
        if SILENT_TRY_SEND_RE.search(line):
            lines.append(line_no)
    return lines


def validate_non_neg_int(config: dict, key: str, config_path: pathlib.Path) -> int | None:
    """Validates that `config[key]` is a non-negative integer (excluding bool)."""
    value = config.get(key)
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        print(
            f"error: invalid `{key}` in {config_path} (expected non-negative int)",
            file=sys.stderr,
        )
        return None
    return value


def validate_string_list(config: dict, key: str, config_path: pathlib.Path) -> list[str] | None:
    """Validates that `config[key]` is a list of non-empty strings."""
    value = config.get(key)
    if not isinstance(value, list) or not all(isinstance(item, str) and item for item in value):
        print(
            f"error: invalid `{key}` in {config_path} (expected list of non-empty strings)",
            file=sys.stderr,
        )
        return None
    return value


def parse_args(argv: list[str]) -> argparse.Namespace:
    """Parses CLI flags for `--repo-root` and `--config`."""
    default_root = pathlib.Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(description="ADR-0001 structural ratchet gate for owo-maker.")
    parser.add_argument(
        "--repo-root",
        type=pathlib.Path,
        default=default_root,
        help="Repository root containing `crates/` and `scripts/`.",
    )
    parser.add_argument(
        "--config",
        type=pathlib.Path,
        default=None,
        help="Path to override-ceiling.json (defaults to <repo-root>/scripts/override-ceiling.json).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """Runs all ADR-0001 structural ratchet checks."""
    args = parse_args(sys.argv[1:] if argv is None else argv)
    repo_root = args.repo_root.resolve()
    config_path = (
        args.config.resolve()
        if args.config is not None
        else (repo_root / "scripts" / "override-ceiling.json")
    )

    try:
        config = json.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as err:
        print(f"error: failed to read {config_path}: {err}", file=sys.stderr)
        return 2

    if not isinstance(config, dict):
        print(f"error: {config_path} must contain a JSON object", file=sys.stderr)
        return 2

    loc_threshold = validate_non_neg_int(config, "god_file_loc_threshold", config_path)
    max_god_files = validate_non_neg_int(config, "max_god_files_gt_2000_loc", config_path)
    max_sha256_impls = validate_non_neg_int(config, "max_duplicate_sha256_impls", config_path)
    max_unsafe_blocks = validate_non_neg_int(config, "max_unsafe_blocks", config_path)
    unsafe_allowlist = validate_string_list(config, "unsafe_file_allowlist", config_path)
    max_silent_drops = validate_non_neg_int(config, "max_silent_try_send_drops", config_path)

    if (
        loc_threshold is None
        or max_god_files is None
        or max_sha256_impls is None
        or max_unsafe_blocks is None
        or unsafe_allowlist is None
        or max_silent_drops is None
    ):
        return 2

    crates_dir = repo_root / "crates"
    if not crates_dir.is_dir():
        print(f"error: crates directory missing: {crates_dir}", file=sys.stderr)
        return 2

    rust_files = sorted(crates_dir.rglob("*.rs"))
    unsafe_allow_set = set(unsafe_allowlist)

    god_files: list[tuple[str, int]] = []
    sha256_files: list[str] = []
    unsafe_by_file: dict[str, list[int]] = {}
    silent_drops_by_file: dict[str, list[int]] = {}

    for full_path in rust_files:
        rel_path = full_path.relative_to(repo_root).as_posix()
        try:
            source = full_path.read_text(encoding="utf-8")
        except OSError as err:
            print(f"error: failed to read {rel_path}: {err}", file=sys.stderr)
            return 2

        loc = len(source.splitlines())
        if loc > loc_threshold:
            god_files.append((rel_path, loc))

        if not is_src_file(rel_path):
            continue

        stripped = strip_rust_comments_and_strings(source)

        if SHA256_K0_RE.search(stripped):
            sha256_files.append(rel_path)

        unsafe_lines = count_unsafe_keywords(stripped)
        if unsafe_lines:
            unsafe_by_file[rel_path] = unsafe_lines

        drop_lines = find_silent_try_send_drops(stripped)
        if drop_lines:
            silent_drops_by_file[rel_path] = drop_lines

    errors: list[str] = []
    hints: list[str] = []

    # 1. God-files > threshold LOC.
    if len(god_files) > max_god_files:
        errors.append(
            f"god-file ceiling breach: {len(god_files)} file(s) exceed {loc_threshold} LOC "
            f"(max_god_files_gt_2000_loc={max_god_files})"
        )
        for rel_path, loc in sorted(god_files, key=lambda item: -item[1]):
            errors.append(f"  {rel_path}: {loc} LOC")
    elif len(god_files) < max_god_files:
        hints.append(
            f"ratchet-down hint: lower max_god_files_gt_2000_loc from {max_god_files} to {len(god_files)}"
        )

    # 2. Duplicate SHA-256 implementations.
    if len(sha256_files) > max_sha256_impls:
        errors.append(
            f"sha256 ceiling breach: {len(sha256_files)} implementation(s) exceed "
            f"max_duplicate_sha256_impls ({max_sha256_impls}): {', '.join(sha256_files)}"
        )
    elif len(sha256_files) < max_sha256_impls:
        hints.append(
            f"ratchet-down hint: lower max_duplicate_sha256_impls from {max_sha256_impls} to {len(sha256_files)}"
        )

    # 3. Production `unsafe` keyword count and file allowlist.
    total_unsafe = sum(len(lines) for lines in unsafe_by_file.values())
    for rel_path, lines in sorted(unsafe_by_file.items()):
        if rel_path not in unsafe_allow_set:
            lines_str = ", ".join(f"L{ln}" for ln in lines)
            errors.append(
                f"unsafe allowlist breach: {rel_path} ({lines_str}) is not in unsafe_file_allowlist"
            )
    if total_unsafe > max_unsafe_blocks:
        errors.append(
            f"unsafe ceiling breach: {total_unsafe} `unsafe` token(s) in crates/*/src/ "
            f"exceed max_unsafe_blocks ({max_unsafe_blocks})"
        )
        for rel_path, lines in sorted(unsafe_by_file.items()):
            lines_str = ", ".join(f"L{ln}" for ln in lines)
            errors.append(f"  {rel_path}: {len(lines)} ({lines_str})")
    elif total_unsafe < max_unsafe_blocks:
        hints.append(
            f"ratchet-down hint: lower max_unsafe_blocks from {max_unsafe_blocks} to {total_unsafe}"
        )
    for rel_path in unsafe_allowlist:
        if rel_path not in unsafe_by_file:
            hints.append(
                f"ratchet-down hint: remove `{rel_path}` from unsafe_file_allowlist (0 unsafe tokens)"
            )

    # 4. Silent `try_send` drops.
    total_drops = sum(len(lines) for lines in silent_drops_by_file.values())
    if total_drops > max_silent_drops:
        errors.append(
            f"silent try_send drop ceiling breach: {total_drops} occurrence(s) exceed "
            f"max_silent_try_send_drops ({max_silent_drops})"
        )
        for rel_path, lines in sorted(silent_drops_by_file.items()):
            lines_str = ", ".join(f"L{ln}" for ln in lines)
            errors.append(f"  {rel_path}: {lines_str}")
    elif total_drops < max_silent_drops:
        hints.append(
            f"ratchet-down hint: lower max_silent_try_send_drops from {max_silent_drops} to {total_drops}"
        )

    if errors:
        print("override-ratchet failed (ADR-0001):", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print(
        f"override-ratchet ok: god_files={len(god_files)}/{max_god_files} (>{loc_threshold} LOC), "
        f"sha256_impls={len(sha256_files)}/{max_sha256_impls}, "
        f"unsafe_blocks={total_unsafe}/{max_unsafe_blocks} ({len(unsafe_by_file)}/{len(unsafe_allowlist)} allowlisted files), "
        f"silent_try_send_drops={total_drops}/{max_silent_drops} "
        f"(scanned {len(rust_files)} .rs files)"
    )
    for hint in hints:
        print(f"  {hint}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Shared offline JSON-protocol, hashing, and path-hygiene helpers for OwO MCAD Python bridges."""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
import pathlib
import sys
from typing import Any, Callable


class BridgeProtocolError(Exception):
    """Typed domain error serialized as structured JSON on stdout with a non-zero exit code."""

    def __init__(self, error_code: str, message: str, details: dict[str, Any] | None = None) -> None:
        """Store machine-readable `error_code`, plain-English `message`, and optional `details`."""
        super().__init__(message)
        self.error_code = error_code
        self.message = message
        self.details = details or {}


class JsonArgumentParser(argparse.ArgumentParser):
    """ArgumentParser subclass converting usage failures into structured BridgeProtocolError."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        """Disable default `--help` SystemExit(0) so flag values cannot emit empty stdout."""
        kwargs.setdefault("add_help", False)
        super().__init__(*args, **kwargs)

    def error(self, message: str) -> None:
        """Raise INVALID_ARGUMENTS instead of writing raw argparse text to stdout/stderr."""
        raise BridgeProtocolError("INVALID_ARGUMENTS", message)


def sha256_file(path: pathlib.Path) -> str:
    """Compute lowercase hexadecimal SHA-256 digest of a regular file via stdlib `file_digest`."""
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def reject_symlink_path(path: pathlib.Path, label: str) -> None:
    """Fail closed when `path` itself is a symbolic link before writing or resolving."""
    if path.is_symlink():
        raise BridgeProtocolError("SYMLINK_REJECTED", f"{label} must not be a symbolic link: {path}")


def validate_no_control_chars(value: str, field_name: str) -> str:
    """Reject ASCII control characters (`0x00..0x1f`, `0x7f`) that break XML 1.0 or CLI safety."""
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise BridgeProtocolError(
            "INVALID_ARGUMENTS",
            f"{field_name} must not contain control characters",
        )
    return value


def _flush_c_stdio() -> None:
    """Flush C-level stdio buffers before restoring POSIX file descriptor 1."""
    try:
        libc = ctypes.CDLL(None)
        libc.fflush(None)
    except OSError:
        pass


def run_json_cli(dispatch_fn: Callable[[list[str] | None], dict[str, Any]], argv: list[str] | None) -> int:
    """Execute `dispatch_fn` with POSIX FD 1 redirected to FD 2 so only one JSON line hits stdout.

    Captures both Python `sys.stdout` and native C/C++ writes (OpenCASCADE / lib3mf) to stderr,
    enforces strict RFC 8259 JSON (`allow_nan=False`), and maps every error to a structured JSON
    envelope with exit code `1`.
    """
    sys.stdout.flush()
    sys.stderr.flush()
    _flush_c_stdio()

    saved_stdout_fd = os.dup(1)
    exit_code = 0
    payload: dict[str, Any]
    try:
        os.dup2(2, 1)
        try:
            payload = dispatch_fn(argv)
        except BridgeProtocolError as exc:
            exit_code = 1
            payload = {"ok": False, "error_code": exc.error_code, "message": exc.message}
            if exc.details:
                payload["details"] = exc.details
        except SystemExit as exc:
            exit_code = 1
            payload = {
                "ok": False,
                "error_code": "INVALID_ARGUMENTS",
                "message": f"CLI exited prematurely with status {exc.code}",
            }
        except Exception as exc:
            exit_code = 1
            payload = {"ok": False, "error_code": "INTERNAL_ERROR", "message": str(exc)}
        finally:
            sys.stdout.flush()
            sys.stderr.flush()
            _flush_c_stdio()
            os.dup2(saved_stdout_fd, 1)
    finally:
        os.close(saved_stdout_fd)

    try:
        encoded = json.dumps(payload, sort_keys=True, allow_nan=False) + "\n"
    except (TypeError, ValueError) as exc:
        exit_code = 1
        encoded = (
            json.dumps(
                {
                    "ok": False,
                    "error_code": "NON_FINITE_RESPONSE",
                    "message": f"Bridge produced non-JSON-serializable value: {exc}",
                },
                sort_keys=True,
                allow_nan=False,
            )
            + "\n"
        )

    sys.stdout.write(encoded)
    sys.stdout.flush()
    return exit_code

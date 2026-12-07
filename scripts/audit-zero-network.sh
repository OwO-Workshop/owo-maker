#!/usr/bin/env bash
# Zero-network Apple Silicon Mach-O binary audit for Zone B1 OwO Maker runtime binaries.
# Checks: file (arm64-only), otool -L (strict dylib allowlist), nm -u (forbidden network symbols),
# and codesign -d --entitlements :- (zero network or unsafe runtime entitlements).
# Compatible with macOS /bin/bash 3.2.
set -euo pipefail

if [ "$(uname -s)" != "Darwin" ]; then
  echo "ERROR: audit-zero-network.sh requires macOS (Darwin)" >&2
  exit 1
fi

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd -P)"

resolve_default_binary() {
  local target_dir=""
  if command -v cargo >/dev/null 2>&1 && command -v python3 >/dev/null 2>&1; then
    target_dir="$(cd -- "$REPO_ROOT" && cargo metadata --format-version 1 --no-deps 2>/dev/null \
      | python3 -c 'import json, sys; print(json.load(sys.stdin)["target_directory"])' 2>/dev/null || true)"
  fi
  if [ -z "$target_dir" ]; then
    target_dir="${CARGO_TARGET_DIR:-${REPO_ROOT}/target}"
  fi
  printf '%s/aarch64-apple-darwin/release/owo-maker\n' "$target_dir"
}

FORBIDDEN_NM_PATTERN='^_*(getaddrinfo|freeaddrinfo|getnameinfo|gethostbyname|gethostbyname2|gethostbyaddr|getservbyname|getservbyport|getprotobyname|res_query|res_search|res_send|res_nquery|res_nsearch|dns_|inet_pton|inet_ntop|inet_addr|inet_aton|inet_ntoa|getifaddrs|freeifaddrs|sendto|recvfrom|sendmsg|recvmsg|CFNetwork|CFStreamCreatePairWithSocketToHost|CFHost|CFHTTP|nw_connection|nw_listener|nw_endpoint|nw_parameters|NSURLSession|NSStream|SecTrust|SSL_|TLS_|curl_|BIO_new_connect)'
FORBIDDEN_ENTITLEMENT_PATTERN='com\.apple\.security\.(network\.client|network\.server|cs\.allow-jit|cs\.allow-unsigned-executable-memory|cs\.disable-library-validation|personal-information\.)'

audit_binary() {
  local bin="$1"
  local failures=0

  if [ ! -f "$bin" ] || [ ! -r "$bin" ]; then
    echo "FAIL: binary not found or not readable: ${bin}" >&2
    return 1
  fi

  # 1. Verify Apple Silicon arm64-only Mach-O executable (no x86_64 or universal binary)
  local file_desc
  file_desc="$(file -b "$bin")"
  case "$file_desc" in
    *"Mach-O 64-bit executable arm64"*) ;;
    *)
      echo "FAIL: ${bin}: expected arm64 Mach-O 64-bit executable, got: ${file_desc}" >&2
      failures=$((failures + 1))
      ;;
  esac
  case "$file_desc" in
    *x86_64*|*universal*)
      echo "FAIL: ${bin}: forbidden x86_64 or universal slice detected: ${file_desc}" >&2
      failures=$((failures + 1))
      ;;
  esac

  # 2. otool -L: strict Zone B1 linked dylib allowlist (zero networking/TLS frameworks)
  local otool_out
  otool_out="$(otool -L "$bin")"
  local lib
  while IFS= read -r lib; do
    [ -z "$lib" ] && continue
    case "$lib" in
      /usr/lib/libSystem.B.dylib|/usr/lib/libiconv.2.dylib)
        ;;
      *)
        echo "FAIL: ${bin}: unexpected linked library (outside Zone B1 allowlist): ${lib}" >&2
        failures=$((failures + 1))
        ;;
    esac
  done <<EOF
$(printf '%s\n' "$otool_out" | tail -n +2 | awk '{ print $1 }')
EOF

  # 3. nm -u: reject DNS, IP/datagram, HTTP, TLS, CFNetwork, and Network.framework symbols
  #    (AF_UNIX local IPC symbols for 0600 control.sock are permitted)
  local nm_out
  nm_out="$(nm -u "$bin")"
  local bad_syms
  bad_syms="$(printf '%s\n' "$nm_out" | grep -E "$FORBIDDEN_NM_PATTERN" || true)"
  if [ -n "$bad_syms" ]; then
    echo "FAIL: ${bin}: forbidden network symbol(s) detected in nm -u:" >&2
    printf '%s\n' "$bad_syms" >&2
    failures=$((failures + 1))
  fi

  # 4. codesign -d --entitlements :-: verify zero network or unsafe runtime entitlements
  local ent_out=""
  if ! ent_out="$(codesign -d --entitlements :- "$bin" 2>/dev/null)"; then
    echo "FAIL: ${bin}: codesign -d --entitlements :- failed (binary must be signed or ad-hoc signed)" >&2
    failures=$((failures + 1))
  elif [ -n "$ent_out" ]; then
    local bad_ent
    bad_ent="$(printf '%s\n' "$ent_out" | grep -E "$FORBIDDEN_ENTITLEMENT_PATTERN" || true)"
    if [ -n "$bad_ent" ]; then
      echo "FAIL: ${bin}: forbidden entitlement(s) detected:" >&2
      printf '%s\n' "$bad_ent" >&2
      failures=$((failures + 1))
    fi
  fi

  if [ "$failures" -ne 0 ]; then
    return 1
  fi

  echo "OK: zero-network audit passed (${bin})"
  return 0
}

if [ "$#" -eq 0 ]; then
  DEFAULT_BIN="$(resolve_default_binary)"
  set -- "$DEFAULT_BIN"
fi

TOTAL_FAILURES=0
for target in "$@"; do
  if ! audit_binary "$target"; then
    TOTAL_FAILURES=$((TOTAL_FAILURES + 1))
  fi
done

if [ "$TOTAL_FAILURES" -ne 0 ]; then
  echo "audit-zero-network.sh: ${TOTAL_FAILURES} binary audit(s) failed" >&2
  exit 1
fi

echo "audit-zero-network.sh: ALL CHECKS PASSED"

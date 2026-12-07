#!/usr/bin/env bash
# Clean removal script for owo-maker (OwO-Workshop/owo-maker).
# Implements policies/release-and-versioning.md §6 (Clean Removal Contract)
# and policies/security.md §2 (Tier-2 Crypto-Shred) & §4 (Zero Shell Injection).
#
# Compatible with macOS /bin/bash 3.2; zero eval; never uses /tmp or /private/tmp.
set -euo pipefail

BUNDLE_ID="com.owoworkshop.owo-maker"
KEYCHAIN_SERVICES=("com.owoworkshop.owo-maker" "owo-maker")

PURGE_DATA=0
DRY_RUN=0
ASSUME_YES=0

usage() {
  cat <<'EOF'
Usage: scripts/uninstall.sh [--purge-data] [--dry-run] [--yes] [-h|--help]

Cleanly uninstall owo-maker from Apple Silicon macOS.

Modes:
  (default)     Tier-1 removal: stop owo-maker processes, unload LaunchAgents,
                remove installed binaries, runtime control.sock, and caches.
                Preserves ~/.config/owo/maker.toml and user runtime data.
  --purge-data  Tier-2 Crypto-Shred removal (policies/security.md §2):
                1. Delete macOS Keychain items first (Crypto-Shred)
                2. Execute Tier-1 removal (processes, LaunchAgents, binaries, caches)
                3. Remove ~/Library/Application Support/owo/maker/ and ~/.config/owo/maker.toml
                4. Run tccutil reset All com.owoworkshop.owo-maker (best-effort)

Options:
  --dry-run     Print every action and path without modifying the system
  --yes         Non-interactive confirmation (for `owo uninstall maker` delegation)
  -h, --help    Show this help text
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --purge-data)
      PURGE_DATA=1
      shift
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --yes)
      ASSUME_YES=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "ERROR: unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

validate_lexical_path() {
  local path="$1"
  local label="$2"

  if [ -z "$path" ]; then
    echo "ERROR: ${label} is empty" >&2
    exit 1
  fi
  case "$path" in
    /*) ;;
    *)
      echo "ERROR: ${label} must be an absolute path: ${path}" >&2
      exit 1
      ;;
  esac
  if [ "$path" = "/" ]; then
    echo "ERROR: ${label} must not be root '/'" >&2
    exit 1
  fi
  case "$path" in
    *$'\n'*|*$'\r'*|*$'\t'*)
      echo "ERROR: ${label} contains disallowed control characters" >&2
      exit 1
      ;;
  esac
  if printf '%s\n' "$path" | grep -qE '(^|/)\.\.(/|$)'; then
    echo "ERROR: ${label} must not contain '..' traversal: ${path}" >&2
    exit 1
  fi
  case "$path" in
    /tmp|/tmp/*|/private/tmp|/private/tmp/*)
      echo "ERROR: ${label} must not reside under /tmp or /private/tmp: ${path}" >&2
      exit 1
      ;;
  esac
}

validate_resolved_not_tmp() {
  local raw="$1"
  local label="$2"
  local probe="$raw"
  while [ ! -e "$probe" ] && [ ! -L "$probe" ]; do
    local parent
    parent="$(dirname -- "$probe")"
    [ "$parent" = "$probe" ] && break
    probe="$parent"
  done
  if [ -d "$probe" ]; then
    local resolved
    resolved="$(cd -- "$probe" && pwd -P)"
    case "$resolved" in
      /tmp|/tmp/*|/private/tmp|/private/tmp/*)
        echo "ERROR: resolved ${label} must not reside under /tmp or /private/tmp: ${resolved}" >&2
        exit 1
        ;;
    esac
  fi
}

# Verify no existing component from $root down through $target (inclusive) is a symlink.
assert_safe_subpath() {
  local root="$1"
  local target="$2"
  local label="$3"

  validate_lexical_path "$target" "$label"

  local root_clean="${root%/}"
  case "$target" in
    "${root_clean}/"*) ;;
    *)
      echo "ERROR: ${label} escapes expected root (${root_clean}): ${target}" >&2
      exit 1
      ;;
  esac

  local rel="${target#"${root_clean}/"}"
  local cur="$root_clean"
  local rest="$rel"
  local comp=""

  while [ -n "$rest" ]; do
    case "$rest" in
      */*)
        comp="${rest%%/*}"
        rest="${rest#*/}"
        ;;
      *)
        comp="$rest"
        rest=""
        ;;
    esac
    [ -z "$comp" ] && continue
    cur="${cur}/${comp}"
    if [ -L "$cur" ]; then
      echo "ERROR: refusing to traverse or modify symlink at ${cur} (${label})" >&2
      exit 1
    fi
  done
}

# Validate HOME fail-closed.
HOME_RAW="${HOME:-}"
validate_lexical_path "$HOME_RAW" "HOME"
if [ -L "$HOME_RAW" ]; then
  echo "ERROR: refusing to operate when HOME itself is a symlink: ${HOME_RAW}" >&2
  exit 1
fi
if [ ! -d "$HOME_RAW" ]; then
  echo "ERROR: HOME directory does not exist: ${HOME_RAW}" >&2
  exit 1
fi
HOME_ROOT="$(cd -- "$HOME_RAW" && pwd -P)"
validate_lexical_path "$HOME_ROOT" "resolved HOME"

# Resolve runtime directory (matches crates/owo-maker-ipc/src/transport.rs).
if [ -n "${OWO_RUNTIME_DIR:-}" ]; then
  validate_lexical_path "$OWO_RUNTIME_DIR" "OWO_RUNTIME_DIR"
  validate_resolved_not_tmp "$OWO_RUNTIME_DIR" "OWO_RUNTIME_DIR"
  if [ -L "$OWO_RUNTIME_DIR" ]; then
    echo "ERROR: refusing to use symlinked OWO_RUNTIME_DIR: ${OWO_RUNTIME_DIR}" >&2
    exit 1
  fi
  RUNTIME_BASE="${OWO_RUNTIME_DIR%/}"
  RUNTIME_MAKER_DIR="${RUNTIME_BASE}/maker"
  assert_safe_subpath "$RUNTIME_BASE" "$RUNTIME_MAKER_DIR" "runtime maker dir"
else
  RUNTIME_MAKER_DIR="${HOME_ROOT}/Library/Application Support/owo/maker"
  assert_safe_subpath "$HOME_ROOT" "$RUNTIME_MAKER_DIR" "runtime maker dir"
fi

CONTROL_SOCK="${RUNTIME_MAKER_DIR}/control.sock"
CONFIG_FILE="${HOME_ROOT}/.config/owo/maker.toml"
CACHE_DIR_BUNDLE="${HOME_ROOT}/Library/Caches/${BUNDLE_ID}"
CACHE_DIR_SHORT="${HOME_ROOT}/Library/Caches/owo-maker"
LAUNCH_AGENTS_DIR="${HOME_ROOT}/Library/LaunchAgents"

HOME_BIN_LOCAL="${HOME_ROOT}/.local/bin/owo-maker"
HOME_BIN_CARGO="${HOME_ROOT}/.cargo/bin/owo-maker"

# Pre-flight symlink and path safety checks for the entire footprint BEFORE any mutation.
if [ -n "${OWO_RUNTIME_DIR:-}" ]; then
  assert_safe_subpath "$RUNTIME_BASE" "$CONTROL_SOCK" "control.sock"
else
  assert_safe_subpath "$HOME_ROOT" "$CONTROL_SOCK" "control.sock"
fi
assert_safe_subpath "$HOME_ROOT" "$CACHE_DIR_BUNDLE" "bundle cache dir"
assert_safe_subpath "$HOME_ROOT" "$CACHE_DIR_SHORT" "short cache dir"
assert_safe_subpath "$HOME_ROOT" "$LAUNCH_AGENTS_DIR" "LaunchAgents dir"
assert_safe_subpath "$HOME_ROOT" "$HOME_BIN_LOCAL" "local bin owo-maker"
assert_safe_subpath "$HOME_ROOT" "$HOME_BIN_CARGO" "cargo bin owo-maker"
if [ "$PURGE_DATA" -eq 1 ]; then
  assert_safe_subpath "$HOME_ROOT" "$CONFIG_FILE" "maker.toml"
fi

# Collect LaunchAgent plists safely (nullglob-free for Bash 3.2).
LAUNCH_PLISTS=()
if [ -d "$LAUNCH_AGENTS_DIR" ]; then
  for plist in "${LAUNCH_AGENTS_DIR}/${BUNDLE_ID}"*.plist; do
    [ -e "$plist" ] || [ -L "$plist" ] || continue
    assert_safe_subpath "$HOME_ROOT" "$plist" "LaunchAgent plist"
    LAUNCH_PLISTS+=("$plist")
  done
fi

# Require confirmation for live runs unless --yes is passed.
if [ "$DRY_RUN" -eq 0 ] && [ "$ASSUME_YES" -eq 0 ]; then
  if [ ! -t 0 ]; then
    echo "ERROR: non-interactive stdin detected; pass --yes to confirm (or --dry-run to preview)." >&2
    exit 1
  fi
  if [ "$PURGE_DATA" -eq 1 ]; then
    printf 'Tier-2 uninstall (--purge-data) will Crypto-Shred Keychain keys and DELETE %s and %s.\n' \
      "$RUNTIME_MAKER_DIR" "$CONFIG_FILE"
  else
    printf 'Tier-1 uninstall will stop owo-maker and remove binaries, sockets, and caches (keeping config and data).\n'
  fi
  printf 'Proceed? [y/N] '
  REPLY=""
  IFS= read -r REPLY || true
  case "$REPLY" in
    y|Y|yes|YES) ;;
    *)
      echo "Aborted."
      exit 1
      ;;
  esac
fi

run_keychain_crypto_shred() {
  local svc
  for svc in "${KEYCHAIN_SERVICES[@]}"; do
    if [ "$DRY_RUN" -eq 1 ]; then
      printf '[dry-run] keychain: security delete-generic-password -s "%s" (all matching entries)\n' "$svc"
    else
      if ! command -v security >/dev/null 2>&1; then
        printf '[keychain] security CLI unavailable; skipped %s\n' "$svc"
        continue
      fi
      local removed=0
      local guard=0
      while [ "$guard" -lt 64 ]; do
        guard=$((guard + 1))
        if security delete-generic-password -s "$svc" >/dev/null 2>&1; then
          removed=$((removed + 1))
        else
          break
        fi
      done
      printf '[keychain] deleted %d item(s) for service %s\n' "$removed" "$svc"
    fi
  done
}

stop_processes() {
  if [ "$DRY_RUN" -eq 1 ]; then
    printf '[dry-run] process: pkill -TERM -x owo-maker (if running)\n'
    return 0
  fi
  if command -v pgrep >/dev/null 2>&1 && pgrep -x owo-maker >/dev/null 2>&1; then
    pkill -TERM -x owo-maker >/dev/null 2>&1 || true
    printf '[process] sent SIGTERM to owo-maker\n'
  else
    printf '[process] no running owo-maker processes found\n'
  fi
}

unload_launch_agents() {
  if [ "${#LAUNCH_PLISTS[@]}" -eq 0 ]; then
    if [ "$DRY_RUN" -eq 1 ]; then
      printf '[dry-run] launchd: no LaunchAgents matching %s/%s*.plist\n' "$LAUNCH_AGENTS_DIR" "$BUNDLE_ID"
    fi
    return 0
  fi
  local uid_num
  uid_num="$(id -u)"
  local plist
  for plist in "${LAUNCH_PLISTS[@]}"; do
    if [ "$DRY_RUN" -eq 1 ]; then
      printf '[dry-run] launchd: launchctl bootout gui/%s -- "%s"\n' "$uid_num" "$plist"
      printf '[dry-run] remove: rm -f -- "%s"\n' "$plist"
    else
      if command -v launchctl >/dev/null 2>&1; then
        launchctl bootout "gui/${uid_num}" "$plist" >/dev/null 2>&1 || true
      fi
      rm -f -- "$plist"
      printf '[launchd] unloaded and removed %s\n' "$plist"
    fi
  done
}

remove_user_binary() {
  local bin_path="$1"
  if [ ! -e "$bin_path" ]; then
    return 0
  fi
  if [ "$DRY_RUN" -eq 1 ]; then
    printf '[dry-run] remove binary: rm -f -- "%s"\n' "$bin_path"
  else
    rm -f -- "$bin_path"
    printf '[binary] removed %s\n' "$bin_path"
  fi
}

check_system_binary() {
  local bin_path="$1"
  if [ ! -e "$bin_path" ] && [ ! -L "$bin_path" ]; then
    return 0
  fi
  if [ -L "$bin_path" ]; then
    local link_target
    link_target="$(readlink -- "$bin_path" || true)"
    case "$link_target" in
      *Cellar/owo-maker/*)
        printf '[homebrew] %s is managed by Homebrew (%s); run: brew uninstall owo-maker\n' "$bin_path" "$link_target"
        return 0
        ;;
      *)
        echo "ERROR: refusing to remove unexpected symlink binary: ${bin_path} -> ${link_target}" >&2
        exit 1
        ;;
    esac
  fi
  if [ "$DRY_RUN" -eq 1 ]; then
    printf '[dry-run] remove binary: rm -f -- "%s"\n' "$bin_path"
  else
    rm -f -- "$bin_path"
    printf '[binary] removed %s\n' "$bin_path"
  fi
}

remove_file_if_present() {
  local target="$1"
  local label="$2"
  if [ ! -e "$target" ]; then
    if [ "$DRY_RUN" -eq 1 ]; then
      printf '[dry-run] skip %s (absent): %s\n' "$label" "$target"
    fi
    return 0
  fi
  if [ "$DRY_RUN" -eq 1 ]; then
    printf '[dry-run] remove %s: rm -f -- "%s"\n' "$label" "$target"
  else
    rm -f -- "$target"
    printf '[remove] removed %s: %s\n' "$label" "$target"
  fi
}

remove_dir_if_present() {
  local target="$1"
  local label="$2"
  if [ ! -e "$target" ]; then
    if [ "$DRY_RUN" -eq 1 ]; then
      printf '[dry-run] skip %s (absent): %s\n' "$label" "$target"
    fi
    return 0
  fi
  if [ "$DRY_RUN" -eq 1 ]; then
    printf '[dry-run] remove %s: rm -rf -- "%s"\n' "$label" "$target"
  else
    rm -rf -- "$target"
    printf '[remove] removed %s: %s\n' "$label" "$target"
  fi
}

run_tcc_reset() {
  if [ "$DRY_RUN" -eq 1 ]; then
    printf '[dry-run] tcc: tccutil reset All %s (best-effort; CLI-only product)\n' "$BUNDLE_ID"
    return 0
  fi
  if command -v tccutil >/dev/null 2>&1; then
    tccutil reset All "$BUNDLE_ID" >/dev/null 2>&1 || true
    printf '[tcc] reset attempted for %s\n' "$BUNDLE_ID"
  else
    printf '[tcc] tccutil unavailable; skipped %s\n' "$BUNDLE_ID"
  fi
}

# --- Execute removal in policy-mandated order ---

if [ "$PURGE_DATA" -eq 1 ]; then
  # Tier-2 Step 1 (FIRST): Keychain Crypto-Shred (policies/security.md §2)
  run_keychain_crypto_shred
fi

# Tier-1: Stop processes, unload LaunchAgents, remove binaries, socket, and caches.
stop_processes
unload_launch_agents
remove_user_binary "$HOME_BIN_LOCAL"
remove_user_binary "$HOME_BIN_CARGO"
if [ "${OWO_UNINSTALL_HOME_ONLY:-0}" != "1" ]; then
  check_system_binary "/opt/homebrew/bin/owo-maker"
  check_system_binary "/usr/local/bin/owo-maker"
fi
remove_file_if_present "$CONTROL_SOCK" "runtime socket"
remove_dir_if_present "$CACHE_DIR_BUNDLE" "bundle cache"
remove_dir_if_present "$CACHE_DIR_SHORT" "cache"

if [ "$PURGE_DATA" -eq 1 ]; then
  # Tier-2 Step 2: Remove persistent runtime directory and config overlay.
  remove_dir_if_present "$RUNTIME_MAKER_DIR" "runtime data dir"
  remove_file_if_present "$CONFIG_FILE" "config file"
  # Tier-2 Step 3: Reset TCC grants where applicable.
  run_tcc_reset
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "OK: Tier-2 (--purge-data) dry-run complete; no files were modified."
  else
    echo "OK: Tier-2 (--purge-data) uninstall complete."
  fi
else
  if [ "$DRY_RUN" -eq 1 ]; then
    printf '[dry-run] preserve: %s (pass --purge-data to remove)\n' "$RUNTIME_MAKER_DIR"
    printf '[dry-run] preserve: %s (pass --purge-data to remove)\n' "$CONFIG_FILE"
    echo "OK: Tier-1 dry-run complete; no files were modified."
  else
    printf 'Preserved user data (%s) and config (%s).\n' "$RUNTIME_MAKER_DIR" "$CONFIG_FILE"
    echo "Re-run with --purge-data for Tier-2 Crypto-Shred removal."
    echo "OK: Tier-1 uninstall complete."
  fi
fi

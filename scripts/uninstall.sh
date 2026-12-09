#!/usr/bin/env bash
# Clean removal script for owo-maker (OwO-Workshop/owo-maker).
# Implements policies/release-and-versioning.md §6 (Clean Removal Contract)
# and policies/security.md §2 (Tier-2 Crypto-Shred) & §4 (Zero Shell Injection).
#
# Compatible with macOS /bin/bash 3.2; zero eval; never uses /tmp or /private/tmp.
set -euo pipefail

BUNDLE_ID="com.owoworkshop.owo-maker"
LAUNCHD_LABEL="dev.constdecimalserrno.owo-maker"
KEYCHAIN_SERVICES=("$BUNDLE_ID" "owo-maker")
SYSTEM_BINS=(
  "/opt/homebrew/bin/owo-maker"
  "/usr/local/bin/owo-maker"
  "/opt/homebrew/bin/owo-cad-mcp"
  "/usr/local/bin/owo-cad-mcp"
  "/opt/homebrew/libexec/owo-maker"
  "/usr/local/libexec/owo-maker"
  "/opt/homebrew/share/owo/components/maker.json"
  "/usr/local/share/owo/components/maker.json"
  "/opt/homebrew/share/owo/components/schemas/maker.schema.json"
  "/usr/local/share/owo/components/schemas/maker.schema.json"
)
SYSTEM_UI_DIRS=(
  "/opt/homebrew/share/owo/components/ui/maker"
  "/usr/local/share/owo/components/ui/maker"
)
HOMEBREW_OPT_PREFIXES=(
  "/opt/homebrew/opt/owo-maker"
  "/usr/local/opt/owo-maker"
)

PURGE_DATA=0
DRY_RUN=0
ASSUME_YES=0

usage() {
  cat <<'EOF'
Usage: scripts/uninstall.sh [--purge-data] [--dry-run] [--yes] [-h|--help]

Cleanly uninstall owo-maker from Apple Silicon macOS.

Modes:
  (default)     Tier-1 removal: unload LaunchAgents, stop owo-maker processes,
                remove installed binaries, runtime control.sock, and caches.
                Preserves ~/.config/owo/maker.toml and user runtime data.
  --purge-data  Tier-2 Crypto-Shred removal (policies/security.md §2):
                1. Delete macOS Keychain items first (Crypto-Shred)
                2. Execute Tier-1 removal (LaunchAgents, processes, binaries, caches)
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

strip_trailing_slashes() {
  local p="$1"
  while [ "$p" != "/" ] && [ "${p%/}" != "$p" ]; do
    p="${p%/}"
  done
  printf '%s' "$p"
}

validate_lexical_path() {
  local raw="$1"
  local label="$2"

  if [ -z "$raw" ]; then
    echo "ERROR: ${label} is empty" >&2
    exit 1
  fi
  case "$raw" in
    /*) ;;
    *)
      echo "ERROR: ${label} must be an absolute path: ${raw}" >&2
      exit 1
      ;;
  esac
  case "$raw" in
    *[[:cntrl:]]*)
      echo "ERROR: ${label} contains disallowed control characters" >&2
      exit 1
      ;;
  esac
  case "/${raw}/" in
    */../*)
      echo "ERROR: ${label} must not contain '..' traversal: ${raw}" >&2
      exit 1
      ;;
  esac
  local path
  path="$(strip_trailing_slashes "$raw")"
  if [ "$path" = "/" ]; then
    echo "ERROR: ${label} must not be root '/'" >&2
    exit 1
  fi
  case "$path" in
    /tmp|/tmp/*|/private/tmp|/private/tmp/*)
      echo "ERROR: ${label} must not reside under /tmp or /private/tmp: ${raw}" >&2
      exit 1
      ;;
  esac
}

validate_resolved_not_tmp() {
  local raw="$1"
  local label="$2"
  local probe
  probe="$(strip_trailing_slashes "$raw")"
  while [ ! -e "$probe" ] && [ ! -L "$probe" ]; do
    local parent
    parent="$(dirname -- "$probe")"
    [ "$parent" = "$probe" ] && break
    probe="$parent"
  done
  if [ -d "$probe" ]; then
    local resolved
    resolved="$(cd -- "$probe" && pwd -P)"
    if [ "$resolved" = "/" ]; then
      echo "ERROR: resolved ${label} must not be root '/'" >&2
      exit 1
    fi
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

  local root_clean
  root_clean="$(strip_trailing_slashes "$root")"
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

# Strip trailing slashes before [ -L ] because POSIX dereferences "symlink/".
HOME_RAW="${HOME:-}"
validate_lexical_path "$HOME_RAW" "HOME"
HOME_NORM="$(strip_trailing_slashes "$HOME_RAW")"
if [ -L "$HOME_NORM" ]; then
  echo "ERROR: refusing to operate when HOME itself is a symlink: ${HOME_RAW}" >&2
  exit 1
fi
if [ ! -d "$HOME_NORM" ]; then
  echo "ERROR: HOME directory does not exist: ${HOME_RAW}" >&2
  exit 1
fi
HOME_ROOT="$(cd -- "$HOME_NORM" && pwd -P)"
validate_lexical_path "$HOME_ROOT" "resolved HOME"

# Resolve runtime directory (matches crates/owo-maker-ipc/src/transport.rs).
if [ -n "${OWO_RUNTIME_DIR:-}" ]; then
  validate_lexical_path "$OWO_RUNTIME_DIR" "OWO_RUNTIME_DIR"
  validate_resolved_not_tmp "$OWO_RUNTIME_DIR" "OWO_RUNTIME_DIR"
  RUNTIME_ROOT="$(strip_trailing_slashes "$OWO_RUNTIME_DIR")"
  if [ -L "$RUNTIME_ROOT" ]; then
    echo "ERROR: refusing to use symlinked OWO_RUNTIME_DIR: ${OWO_RUNTIME_DIR}" >&2
    exit 1
  fi
  if [ -d "$RUNTIME_ROOT" ]; then
    RUNTIME_RESOLVED="$(cd -- "$RUNTIME_ROOT" && pwd -P)"
    if [ "$RUNTIME_RESOLVED" != "$RUNTIME_ROOT" ]; then
      echo "ERROR: refusing OWO_RUNTIME_DIR with symlinked ancestor: ${OWO_RUNTIME_DIR} (resolved: ${RUNTIME_RESOLVED})" >&2
      exit 1
    fi
  fi
  RUNTIME_MAKER_DIR="${RUNTIME_ROOT}/maker"
else
  RUNTIME_ROOT="$HOME_ROOT"
  RUNTIME_MAKER_DIR="${HOME_ROOT}/Library/Application Support/owo/maker"
fi

CONTROL_SOCK="${RUNTIME_MAKER_DIR}/control.sock"
CONFIG_FILE="${HOME_ROOT}/.config/owo/maker.toml"
CACHE_DIR_BUNDLE="${HOME_ROOT}/Library/Caches/${BUNDLE_ID}"
CACHE_DIR_SHORT="${HOME_ROOT}/Library/Caches/owo-maker"
LAUNCH_AGENTS_DIR="${HOME_ROOT}/Library/LaunchAgents"
HOME_BIN_LOCAL="${HOME_ROOT}/.local/bin/owo-maker"
HOME_BIN_CARGO="${HOME_ROOT}/.cargo/bin/owo-maker"
HOME_BIN_LEGACY_LOCAL="${HOME_ROOT}/.local/bin/owo-cad-mcp"
HOME_BIN_LEGACY_CARGO="${HOME_ROOT}/.cargo/bin/owo-cad-mcp"
HOME_LIBEXEC_LOCAL="${HOME_ROOT}/.local/libexec/owo-maker"
HOME_MANIFEST_LOCAL="${HOME_ROOT}/.local/share/owo/components/maker.json"
HOME_SCHEMA_LOCAL="${HOME_ROOT}/.local/share/owo/components/schemas/maker.schema.json"
HOME_UI_DIR_LOCAL="${HOME_ROOT}/.local/share/owo/components/ui/maker"

# Pre-flight symlink and path safety checks for the entire footprint BEFORE any mutation.
assert_safe_subpath "$RUNTIME_ROOT" "$CONTROL_SOCK" "control.sock"
assert_safe_subpath "$HOME_ROOT" "$CACHE_DIR_BUNDLE" "bundle cache dir"
assert_safe_subpath "$HOME_ROOT" "$CACHE_DIR_SHORT" "short cache dir"
assert_safe_subpath "$HOME_ROOT" "$LAUNCH_AGENTS_DIR" "LaunchAgents dir"
assert_safe_subpath "$HOME_ROOT" "$HOME_BIN_LOCAL" "local bin owo-maker"
assert_safe_subpath "$HOME_ROOT" "$HOME_BIN_CARGO" "cargo bin owo-maker"
assert_safe_subpath "$HOME_ROOT" "$HOME_BIN_LEGACY_LOCAL" "local bin legacy owo-cad-mcp"
assert_safe_subpath "$HOME_ROOT" "$HOME_BIN_LEGACY_CARGO" "cargo bin legacy owo-cad-mcp"
assert_safe_subpath "$HOME_ROOT" "$HOME_LIBEXEC_LOCAL" "local libexec owo-maker"
assert_safe_subpath "$HOME_ROOT" "$HOME_MANIFEST_LOCAL" "local component manifest"
assert_safe_subpath "$HOME_ROOT" "$HOME_SCHEMA_LOCAL" "local component schema"
assert_safe_subpath "$HOME_ROOT" "$HOME_UI_DIR_LOCAL" "local component ui bundle"
if [ "$PURGE_DATA" -eq 1 ]; then
  assert_safe_subpath "$HOME_ROOT" "$CONFIG_FILE" "maker.toml"
fi

SYSTEM_BINS_TO_REMOVE=()
SYSTEM_DIRS_TO_REMOVE=()
SYSTEM_BINS_HOMEBREW=()
if [ "${OWO_UNINSTALL_HOME_ONLY:-0}" != "1" ]; then
  for bin_path in "${SYSTEM_BINS[@]}"; do
    [ -e "$bin_path" ] || [ -L "$bin_path" ] || continue
    if [ -L "$bin_path" ]; then
      link_target="$(readlink -- "$bin_path" || true)"
      case "$link_target" in
        *Cellar/owo-maker/*)
          SYSTEM_BINS_HOMEBREW+=("${bin_path} -> ${link_target}")
          ;;
        *)
          echo "ERROR: refusing to remove unexpected symlink binary: ${bin_path} -> ${link_target}" >&2
          exit 1
          ;;
      esac
    else
      parent_dir="$(dirname -- "$bin_path")"
      resolved_parent="$(cd -- "$parent_dir" && pwd -P)"
      if [ "$resolved_parent" != "$parent_dir" ]; then
        case "$resolved_parent" in
          */Cellar/owo-maker/*)
            SYSTEM_BINS_HOMEBREW+=("${bin_path} (via ${resolved_parent})")
            ;;
          *)
            echo "ERROR: refusing to remove file under unexpected symlinked directory: ${bin_path} (resolved parent: ${resolved_parent})" >&2
            exit 1
            ;;
        esac
      else
        SYSTEM_BINS_TO_REMOVE+=("$bin_path")
      fi
    fi
  done
  for ui_dir in "${SYSTEM_UI_DIRS[@]}"; do
    [ -e "$ui_dir" ] || [ -L "$ui_dir" ] || continue
    if [ -L "$ui_dir" ]; then
      link_target="$(readlink -- "$ui_dir" || true)"
      case "$link_target" in
        *Cellar/owo-maker/*)
          SYSTEM_BINS_HOMEBREW+=("${ui_dir} -> ${link_target}")
          ;;
        *)
          echo "ERROR: refusing to remove unexpected symlink UI bundle dir: ${ui_dir} -> ${link_target}" >&2
          exit 1
          ;;
      esac
    elif [ -d "$ui_dir" ]; then
      parent_dir="$(dirname -- "$ui_dir")"
      resolved_parent="$(cd -- "$parent_dir" && pwd -P)"
      if [ "$resolved_parent" != "$parent_dir" ]; then
        case "$resolved_parent" in
          */Cellar/owo-maker/*)
            SYSTEM_BINS_HOMEBREW+=("${ui_dir} (via ${resolved_parent})")
            ;;
          *)
            echo "ERROR: refusing to remove UI bundle dir under unexpected symlinked directory: ${ui_dir} (resolved parent: ${resolved_parent})" >&2
            exit 1
            ;;
        esac
      else
        has_hb_link=0
        for ui_entry in "${ui_dir}"/*; do
          [ -e "$ui_entry" ] || [ -L "$ui_entry" ] || continue
          if [ -L "$ui_entry" ]; then
            entry_target="$(readlink -- "$ui_entry" || true)"
            case "$entry_target" in
              *Cellar/owo-maker/*)
                has_hb_link=1
                SYSTEM_BINS_HOMEBREW+=("${ui_entry} -> ${entry_target}")
                ;;
              *)
                echo "ERROR: refusing to remove unexpected symlink in UI bundle dir: ${ui_entry} -> ${entry_target}" >&2
                exit 1
                ;;
            esac
          fi
        done
        if [ "$has_hb_link" -eq 0 ]; then
          SYSTEM_DIRS_TO_REMOVE+=("$ui_dir")
        fi
      fi
    else
      echo "ERROR: refusing to remove non-directory at UI bundle path: ${ui_dir}" >&2
      exit 1
    fi
  done
  for opt_prefix in "${HOMEBREW_OPT_PREFIXES[@]}"; do
    opt_libexec="${opt_prefix}/libexec/owo-maker"
    if [ -L "$opt_prefix" ] && [ -e "$opt_libexec" ]; then
      link_target="$(readlink -- "$opt_prefix" || true)"
      case "$link_target" in
        *Cellar/owo-maker/*)
          SYSTEM_BINS_HOMEBREW+=("${opt_libexec} (via ${opt_prefix} -> ${link_target})")
          ;;
      esac
    fi
  done
fi

# Collect LaunchAgent plists safely (nullglob-free for Bash 3.2).
LAUNCH_PLISTS=()
if [ -d "$LAUNCH_AGENTS_DIR" ]; then
  for plist in "${LAUNCH_AGENTS_DIR}/${BUNDLE_ID}"*.plist "${LAUNCH_AGENTS_DIR}/${LAUNCHD_LABEL}"*.plist; do
    [ -e "$plist" ] || [ -L "$plist" ] || continue
    assert_safe_subpath "$HOME_ROOT" "$plist" "LaunchAgent plist"
    LAUNCH_PLISTS+=("$plist")
  done
fi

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
        local rc=0
        security delete-generic-password -s "$svc" >/dev/null 2>&1 || rc=$?
        if [ "$rc" -eq 0 ]; then
          removed=$((removed + 1))
        elif [ "$rc" -eq 44 ]; then
          # errSecItemNotFound: no remaining Keychain entries for this service.
          break
        else
          echo "ERROR: Keychain Crypto-Shred failed for service '${svc}' (security exit ${rc}); aborting fail-closed." >&2
          exit 1
        fi
      done
      printf '[keychain] deleted %d item(s) for service %s\n' "$removed" "$svc"
    fi
  done
}

unload_launch_agents() {
  if [ "${#LAUNCH_PLISTS[@]}" -eq 0 ]; then
    if [ "$DRY_RUN" -eq 1 ]; then
      printf '[dry-run] launchd: no LaunchAgents matching %s/%s*.plist or %s/%s*.plist\n' \
        "$LAUNCH_AGENTS_DIR" "$BUNDLE_ID" "$LAUNCH_AGENTS_DIR" "$LAUNCHD_LABEL"
    fi
    return 0
  fi
  local uid_num
  uid_num="$(id -u)"
  local plist
  for plist in "${LAUNCH_PLISTS[@]}"; do
    if [ "$DRY_RUN" -eq 1 ]; then
      printf '[dry-run] launchd: launchctl bootout gui/%s "%s"\n' "$uid_num" "$plist"
      printf '[dry-run] remove: rm -f -- "%s"\n' "$plist"
    else
      if [ -L "$plist" ]; then
        echo "ERROR: refusing to remove symlink LaunchAgent: ${plist}" >&2
        exit 1
      fi
      if command -v launchctl >/dev/null 2>&1; then
        launchctl bootout "gui/${uid_num}" "$plist" >/dev/null 2>&1 || true
      fi
      rm -f -- "$plist"
      printf '[launchd] unloaded and removed %s\n' "$plist"
    fi
  done
}

stop_processes() {
  local uid_num
  uid_num="$(id -u)"
  local proc_name
  for proc_name in owo-maker owo-cad-mcp; do
    if [ "$DRY_RUN" -eq 1 ]; then
      printf '[dry-run] process: pkill -TERM -u %s -x %s (if running)\n' "$uid_num" "$proc_name"
      continue
    fi
    if command -v pgrep >/dev/null 2>&1 && pgrep -u "$uid_num" -x "$proc_name" >/dev/null 2>&1; then
      pkill -TERM -u "$uid_num" -x "$proc_name" >/dev/null 2>&1 || true
      printf '[process] sent SIGTERM to %s\n' "$proc_name"
    else
      printf '[process] no running %s processes found\n' "$proc_name"
    fi
  done
}

remove_path() {
  local rm_flags="$1"
  local target="$2"
  local label="$3"
  local log_absent="${4:-1}"

  if [ -L "$target" ]; then
    echo "ERROR: refusing to remove symlink target: ${target} (${label})" >&2
    exit 1
  fi
  if [ ! -e "$target" ]; then
    if [ "$DRY_RUN" -eq 1 ] && [ "$log_absent" -eq 1 ]; then
      printf '[dry-run] skip %s (absent): %s\n' "$label" "$target"
    fi
    return 0
  fi
  if [ "$DRY_RUN" -eq 1 ]; then
    printf '[dry-run] remove %s: rm %s -- "%s"\n' "$label" "$rm_flags" "$target"
  else
    rm "$rm_flags" -- "$target"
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

# Tier-1: Unload LaunchAgents first (prevents KeepAlive respawn), stop processes,
# remove binaries, socket, and caches.
unload_launch_agents
stop_processes
remove_path -f "$HOME_BIN_LOCAL" "binary" 0
remove_path -f "$HOME_BIN_CARGO" "binary" 0
remove_path -f "$HOME_BIN_LEGACY_LOCAL" "legacy binary" 0
remove_path -f "$HOME_BIN_LEGACY_CARGO" "legacy binary" 0
remove_path -f "$HOME_LIBEXEC_LOCAL" "libexec daemon binary" 0
remove_path -f "$HOME_MANIFEST_LOCAL" "component manifest" 0
remove_path -f "$HOME_SCHEMA_LOCAL" "component config schema" 0
remove_path -rf "$HOME_UI_DIR_LOCAL" "component ui bundle" 0
if [ "${#SYSTEM_BINS_HOMEBREW[@]}" -gt 0 ]; then
  for hb in "${SYSTEM_BINS_HOMEBREW[@]}"; do
    printf '[homebrew] %s is managed by Homebrew; run: brew uninstall owo-maker\n' "$hb"
  done
fi
if [ "${#SYSTEM_BINS_TO_REMOVE[@]}" -gt 0 ]; then
  for bin_path in "${SYSTEM_BINS_TO_REMOVE[@]}"; do
    remove_path -f "$bin_path" "binary" 0
  done
fi
if [ "${#SYSTEM_DIRS_TO_REMOVE[@]}" -gt 0 ]; then
  for dir_path in "${SYSTEM_DIRS_TO_REMOVE[@]}"; do
    remove_path -rf "$dir_path" "component ui bundle" 0
  done
fi
remove_path -f "$CONTROL_SOCK" "runtime socket" 1
remove_path -rf "$CACHE_DIR_BUNDLE" "bundle cache" 1
remove_path -rf "$CACHE_DIR_SHORT" "cache" 1

if [ "$PURGE_DATA" -eq 1 ]; then
  # Tier-2 Step 2: Remove persistent runtime directory and config overlay.
  remove_path -rf "$RUNTIME_MAKER_DIR" "runtime data dir" 1
  remove_path -f "$CONFIG_FILE" "config file" 1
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

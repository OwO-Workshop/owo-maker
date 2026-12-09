#!/usr/bin/env bash
# Build, zero-network audit, and package owo-maker for Apple Silicon (aarch64-apple-darwin).
# Produces:
#   <out-dir>/owo-maker-<X.Y.Z>-aarch64-apple-darwin.tar.gz
#   <out-dir>/SHA256SUMS.txt
# Never runs `gh release create` (GitHub Releases are CI-only per release-and-versioning.md).
# Compatible with macOS /bin/bash 3.2; never uses /tmp or /private/tmp.
set -euo pipefail

if [ "$(uname -s)" != "Darwin" ] || [ "$(uname -m)" != "arm64" ]; then
  echo "ERROR: package-release.sh requires Apple Silicon macOS (aarch64-apple-darwin)" >&2
  exit 1
fi

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd -P)"

OUT_DIR="${REPO_ROOT}/dist"
EXPECTED_VERSION=""
SKIP_BUILD=0

usage() {
  cat <<'EOF'
Usage: scripts/package-release.sh [--out-dir <dir>] [--version <X.Y.Z>] [--skip-build]

Options:
  --out-dir <dir>     Output directory for tarball and SHA256SUMS.txt (default: ./dist; /tmp forbidden)
  --version <X.Y.Z>   Expected SemVer version (must match Cargo.toml [workspace.package] version)
  --skip-build        Skip cargo build and package an already-built release binary
  -h, --help          Show this help text
EOF
}

reject_forbidden_dir() {
  local raw="$1"
  local probe="$raw"
  if printf '%s\n' "$raw" | grep -qE '(^|/)\.\.(/|$)'; then
    echo "ERROR: --out-dir must not contain '..' path components: ${raw}" >&2
    exit 1
  fi
  # Walk up to nearest existing ancestor and resolve symlinks before any mkdir.
  while [ ! -e "$probe" ]; do
    local parent
    parent="$(dirname -- "$probe")"
    [ "$parent" = "$probe" ] && break
    probe="$parent"
  done
  local resolved=""
  if [ -d "$probe" ]; then
    resolved="$(cd -- "$probe" && pwd -P)"
  else
    resolved="$probe"
  fi
  case "$resolved" in
    /tmp|/tmp/*|/private/tmp|/private/tmp/*)
      echo "ERROR: --out-dir must not reside under /tmp or /private/tmp: ${raw} (resolved: ${resolved})" >&2
      exit 1
      ;;
  esac
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --out-dir)
      [ "$#" -ge 2 ] && [ -n "$2" ] || { echo "ERROR: --out-dir requires a non-empty value" >&2; exit 2; }
      OUT_DIR="$2"
      shift 2
      ;;
    --version)
      [ "$#" -ge 2 ] && [ -n "$2" ] || { echo "ERROR: --version requires a non-empty value" >&2; exit 2; }
      EXPECTED_VERSION="$2"
      shift 2
      ;;
    --skip-build)
      SKIP_BUILD=1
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

reject_forbidden_dir "$OUT_DIR"

WORKSPACE_VERSION="$(awk '/^\[workspace\.package\]/{in_wp=1; next} /^\[/{in_wp=0} in_wp && /^version[[:space:]]*=/{gsub(/.*=[[:space:]]*"|".*/, ""); print; exit}' "${REPO_ROOT}/Cargo.toml")"
if [ -z "$WORKSPACE_VERSION" ]; then
  echo "ERROR: failed to parse [workspace.package] version from Cargo.toml" >&2
  exit 1
fi

if ! printf '%s\n' "$WORKSPACE_VERSION" | grep -qE '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$'; then
  echo "ERROR: invalid SemVer version in Cargo.toml: ${WORKSPACE_VERSION}" >&2
  exit 1
fi

if [ -n "$EXPECTED_VERSION" ] && [ "$EXPECTED_VERSION" != "$WORKSPACE_VERSION" ]; then
  echo "ERROR: --version (${EXPECTED_VERSION}) does not match Cargo.toml (${WORKSPACE_VERSION})" >&2
  exit 1
fi

VERSION="$WORKSPACE_VERSION"
TARGET_TRIPLE="aarch64-apple-darwin"
ARCHIVE_STEM="owo-maker-${VERSION}-${TARGET_TRIPLE}"
TARBALL_NAME="${ARCHIVE_STEM}.tar.gz"

if [ "$SKIP_BUILD" -eq 0 ]; then
  echo "==> Building owo-maker ${VERSION} (${TARGET_TRIPLE}, -C target-cpu=apple-m1, --locked)"
  (
    cd -- "$REPO_ROOT"
    RUSTFLAGS="${RUSTFLAGS:+${RUSTFLAGS} }-C target-cpu=apple-m1" \
      cargo build --release --locked --target "$TARGET_TRIPLE" -p owo-maker-cli --bin owo-maker
  )
fi

TARGET_DIR=""
if command -v cargo >/dev/null 2>&1 && command -v python3 >/dev/null 2>&1; then
  TARGET_DIR="$(cd -- "$REPO_ROOT" && cargo metadata --format-version 1 --no-deps 2>/dev/null \
    | python3 -c 'import json, sys; print(json.load(sys.stdin)["target_directory"])' 2>/dev/null || true)"
fi
if [ -z "$TARGET_DIR" ]; then
  TARGET_DIR="${CARGO_TARGET_DIR:-${REPO_ROOT}/target}"
fi

BIN_PATH="${TARGET_DIR}/${TARGET_TRIPLE}/release/owo-maker"
if [ ! -x "$BIN_PATH" ]; then
  echo "ERROR: built release binary not found or not executable: ${BIN_PATH}" >&2
  exit 1
fi

echo "==> Auditing release binary for zero-network compliance"
"${REPO_ROOT}/scripts/audit-zero-network.sh" "$BIN_PATH"

mkdir -p -- "$OUT_DIR"
OUT_DIR_ABS="$(cd -- "$OUT_DIR" && pwd -P)"
case "$OUT_DIR_ABS" in
  /tmp|/tmp/*|/private/tmp|/private/tmp/*)
    echo "ERROR: resolved --out-dir must not reside under /tmp or /private/tmp: ${OUT_DIR_ABS}" >&2
    exit 1
    ;;
esac

umask 077
STAGE_WORK="$(mktemp -d "${OUT_DIR_ABS}/.stage-owo-maker.XXXXXX")"

cleanup() {
  if [ -n "${STAGE_WORK:-}" ] && [ -e "$STAGE_WORK" ]; then
    rm -rf -- "$STAGE_WORK"
  fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

MANIFEST_SRC="${REPO_ROOT}/packaging/components/maker.json"
SCHEMA_SRC="${REPO_ROOT}/.owo-spec/schemas/v1/maker.schema.json"
UI_SRC_DIR="${REPO_ROOT}/ui"
if [ ! -f "$MANIFEST_SRC" ]; then
  echo "ERROR: component manifest not found: ${MANIFEST_SRC}" >&2
  exit 1
fi
if [ ! -f "$SCHEMA_SRC" ]; then
  echo "ERROR: synced config schema not found: ${SCHEMA_SRC}" >&2
  exit 1
fi
for ui_file in index.html maker.css maker.js; do
  if [ ! -f "${UI_SRC_DIR}/${ui_file}" ]; then
    echo "ERROR: UI bundle asset not found: ${UI_SRC_DIR}/${ui_file}" >&2
    exit 1
  fi
done

STAGE_ROOT="${STAGE_WORK}/${ARCHIVE_STEM}"
mkdir -p -- "${STAGE_ROOT}/libexec" "${STAGE_ROOT}/share/owo/components/schemas" "${STAGE_ROOT}/share/owo/components/ui/maker"
install -m 0755 -- "$BIN_PATH" "${STAGE_ROOT}/libexec/owo-maker"
install -m 0644 -- "$MANIFEST_SRC" "${STAGE_ROOT}/share/owo/components/maker.json"
install -m 0644 -- "$SCHEMA_SRC" "${STAGE_ROOT}/share/owo/components/schemas/maker.schema.json"
install -m 0644 -- "${UI_SRC_DIR}/index.html" "${STAGE_ROOT}/share/owo/components/ui/maker/index.html"
install -m 0644 -- "${UI_SRC_DIR}/maker.css" "${STAGE_ROOT}/share/owo/components/ui/maker/maker.css"
install -m 0644 -- "${UI_SRC_DIR}/maker.js" "${STAGE_ROOT}/share/owo/components/ui/maker/maker.js"
install -m 0644 -- "${REPO_ROOT}/packaging/launchd/dev.constdecimalserrno.owo-maker.plist" "${STAGE_ROOT}/dev.constdecimalserrno.owo-maker.plist"
install -m 0755 -- "${REPO_ROOT}/scripts/uninstall.sh" "${STAGE_ROOT}/uninstall.sh"
install -m 0644 -- "${REPO_ROOT}/LICENSE" "${STAGE_ROOT}/LICENSE"
install -m 0644 -- "${REPO_ROOT}/README.md" "${STAGE_ROOT}/README.md"

TARBALL_TMP="${STAGE_WORK}/${TARBALL_NAME}"
COPYFILE_DISABLE=1 tar -C "$STAGE_WORK" -czf "$TARBALL_TMP" \
  "${ARCHIVE_STEM}/LICENSE" \
  "${ARCHIVE_STEM}/README.md" \
  "${ARCHIVE_STEM}/dev.constdecimalserrno.owo-maker.plist" \
  "${ARCHIVE_STEM}/libexec/owo-maker" \
  "${ARCHIVE_STEM}/share/owo/components/maker.json" \
  "${ARCHIVE_STEM}/share/owo/components/schemas/maker.schema.json" \
  "${ARCHIVE_STEM}/share/owo/components/ui/maker/index.html" \
  "${ARCHIVE_STEM}/share/owo/components/ui/maker/maker.css" \
  "${ARCHIVE_STEM}/share/owo/components/ui/maker/maker.js" \
  "${ARCHIVE_STEM}/uninstall.sh"

chmod 0644 "$TARBALL_TMP"
mv -f -- "$TARBALL_TMP" "${OUT_DIR_ABS}/${TARBALL_NAME}"

SUMS_TMP="${STAGE_WORK}/SHA256SUMS.txt"
(
  cd -- "$OUT_DIR_ABS"
  shasum -a 256 "$TARBALL_NAME" > "$SUMS_TMP"
)
chmod 0644 "$SUMS_TMP"
mv -f -- "$SUMS_TMP" "${OUT_DIR_ABS}/SHA256SUMS.txt"

(
  cd -- "$OUT_DIR_ABS"
  shasum -a 256 -c SHA256SUMS.txt
)

echo "OK: packaged ${OUT_DIR_ABS}/${TARBALL_NAME} and verified SHA256SUMS.txt"

#!/usr/bin/env bash
# Automated tests for scripts/uninstall.sh (Tier-1, Tier-2 Crypto-Shred, dry-run,
# non-interactive gating, Bash 3.2 syntax, and symlink/path safety).
# Compatible with macOS /bin/bash 3.2; never uses /tmp or /private/tmp.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd -P)"
UNINSTALL_SCRIPT="${REPO_ROOT}/scripts/uninstall.sh"

TMP_BASE="${OWO_UNINSTALL_TEST_TMPDIR:-${RUNNER_TEMP:-${REPO_ROOT}/.uninstall-test-tmp}}"
PROBE="$TMP_BASE"
while [ ! -e "$PROBE" ]; do
  PARENT="$(dirname -- "$PROBE")"
  [ "$PARENT" = "$PROBE" ] && break
  PROBE="$PARENT"
done
RESOLVED_PROBE="$(cd -- "$PROBE" && pwd -P)"
case "$RESOLVED_PROBE" in
  /tmp|/tmp/*|/private/tmp|/private/tmp/*)
    echo "ERROR: OWO_UNINSTALL_TEST_TMPDIR must not use /tmp or /private/tmp: ${TMP_BASE}" >&2
    exit 1
    ;;
esac

mkdir -p -- "$TMP_BASE"
umask 077
WORK_DIR="$(mktemp -d "${TMP_BASE%/}/uninstall-test.XXXXXX")"

cleanup() {
  if [ -n "${WORK_DIR:-}" ] && [ -e "$WORK_DIR" ]; then
    rm -rf -- "$WORK_DIR"
  fi
  if [ -z "${OWO_UNINSTALL_TEST_TMPDIR:-}" ] && [ -z "${RUNNER_TEMP:-}" ]; then
    rmdir -- "${REPO_ROOT}/.uninstall-test-tmp" 2>/dev/null || true
  fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

fail() {
  printf 'FAIL: %s\n' "$1" >&2
  exit 1
}

ok() {
  printf 'OK: %s\n' "$1"
}

expect_fail() {
  local desc="$1"
  shift
  if "$@" >/dev/null 2>&1; then
    fail "expected failure but succeeded: ${desc}"
  fi
  ok "rejected as expected: ${desc}"
}

# Create stub macOS tools (security, tccutil, launchctl, pgrep, pkill) that log calls
# to $STUB_LOG without touching the real host system.
STUB_BIN="${WORK_DIR}/stub-bin"
mkdir -p -- "$STUB_BIN"

cat > "${STUB_BIN}/security" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf 'security %s\n' "$*" >> "${STUB_LOG}"
if [ -n "${STUB_SECURITY_FAIL_RC:-}" ]; then
  exit "${STUB_SECURITY_FAIL_RC}"
fi
# Simulate finding one item on first call per service, then errSecItemNotFound (44).
STATE_FILE="${STUB_STATE_DIR}/security_$(printf '%s' "$*" | tr -cs 'A-Za-z0-9' '_')"
if [ ! -e "$STATE_FILE" ]; then
  : > "$STATE_FILE"
  exit 0
fi
exit 44
EOF
chmod 0755 "${STUB_BIN}/security"

for tool in tccutil launchctl pkill; do
  cat > "${STUB_BIN}/${tool}" <<EOF
#!/usr/bin/env bash
set -euo pipefail
printf '${tool} %s\n' "\$*" >> "\${STUB_LOG}"
exit 0
EOF
  chmod 0755 "${STUB_BIN}/${tool}"
done

cat > "${STUB_BIN}/pgrep" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf 'pgrep %s\n' "$*" >> "${STUB_LOG}"
exit 1
EOF
chmod 0755 "${STUB_BIN}/pgrep"

run_uninstall() {
  local home_dir="$1"
  local log_file="$2"
  local state_dir="$3"
  shift 3
  HOME="$home_dir" \
  PATH="${STUB_BIN}:${PATH}" \
  STUB_LOG="$log_file" \
  STUB_STATE_DIR="$state_dir" \
  OWO_UNINSTALL_HOME_ONLY=1 \
  "$UNINSTALL_SCRIPT" "$@"
}

make_fake_home() {
  local dir="$1"
  mkdir -p -- \
    "${dir}/.local/bin" \
    "${dir}/.local/libexec" \
    "${dir}/.local/share/owo/components/schemas" \
    "${dir}/.local/share/owo/components/ui/maker" \
    "${dir}/.cargo/bin" \
    "${dir}/.config/owo" \
    "${dir}/Library/Application Support/owo/maker/approvals" \
    "${dir}/Library/Application Support/owo/other-product" \
    "${dir}/Library/Caches/com.owoworkshop.owo-maker" \
    "${dir}/Library/Caches/owo-maker" \
    "${dir}/Library/LaunchAgents"

  printf '#!/usr/bin/env bash\necho owo-maker\n' > "${dir}/.local/bin/owo-maker"
  chmod 0755 "${dir}/.local/bin/owo-maker"
  printf '#!/usr/bin/env bash\necho owo-maker\n' > "${dir}/.local/libexec/owo-maker"
  chmod 0755 "${dir}/.local/libexec/owo-maker"
  printf '{"schema_version":1,"service_id":"maker"}\n' > "${dir}/.local/share/owo/components/maker.json"
  chmod 0644 "${dir}/.local/share/owo/components/maker.json"
  printf '{"title":"OwO Maker Configuration (maker.toml)"}\n' > "${dir}/.local/share/owo/components/schemas/maker.schema.json"
  chmod 0644 "${dir}/.local/share/owo/components/schemas/maker.schema.json"
  printf '<!doctype html>\n' > "${dir}/.local/share/owo/components/ui/maker/index.html"
  printf 'body{}\n' > "${dir}/.local/share/owo/components/ui/maker/maker.css"
  printf '// maker\n' > "${dir}/.local/share/owo/components/ui/maker/maker.js"
  chmod 0644 "${dir}/.local/share/owo/components/ui/maker/index.html" \
    "${dir}/.local/share/owo/components/ui/maker/maker.css" \
    "${dir}/.local/share/owo/components/ui/maker/maker.js"
  printf '#!/usr/bin/env bash\necho owo-maker\n' > "${dir}/.cargo/bin/owo-maker"
  chmod 0755 "${dir}/.cargo/bin/owo-maker"
  printf '#!/usr/bin/env bash\necho owo-cad-mcp\n' > "${dir}/.local/bin/owo-cad-mcp"
  chmod 0755 "${dir}/.local/bin/owo-cad-mcp"
  printf '#!/usr/bin/env bash\necho owo-cad-mcp\n' > "${dir}/.cargo/bin/owo-cad-mcp"
  chmod 0755 "${dir}/.cargo/bin/owo-cad-mcp"

  printf 'local_only = true\n' > "${dir}/.config/owo/maker.toml"
  chmod 0600 "${dir}/.config/owo/maker.toml"
  printf 'profile = "default"\n' > "${dir}/.config/owo/owo.toml"
  chmod 0600 "${dir}/.config/owo/owo.toml"

  printf 'sock-placeholder\n' > "${dir}/Library/Application Support/owo/maker/control.sock"
  printf '{"id":"card-1"}\n' > "${dir}/Library/Application Support/owo/maker/approvals/card-1.json"
  printf 'keep-me\n' > "${dir}/Library/Application Support/owo/other-product/state.txt"
  printf 'cache-data\n' > "${dir}/Library/Caches/com.owoworkshop.owo-maker/cache.bin"
  printf 'cache-data\n' > "${dir}/Library/Caches/owo-maker/cache.bin"
  printf '<plist/>\n' > "${dir}/Library/LaunchAgents/com.owoworkshop.owo-maker.plist"
  printf '<plist/>\n' > "${dir}/Library/LaunchAgents/dev.constdecimalserrno.owo-maker.plist"
}

echo "==> 1. Checking script existence, permissions, and Bash 3.2 syntax"
[ -x "$UNINSTALL_SCRIPT" ] || fail "missing or non-executable: ${UNINSTALL_SCRIPT}"
/bin/bash -n "$UNINSTALL_SCRIPT" || fail "bash -n failed: ${UNINSTALL_SCRIPT}"
/bin/bash -n "${REPO_ROOT}/scripts/test-uninstall.sh" || fail "bash -n failed: test-uninstall.sh"
if grep -qE '(^|[^A-Za-z0-9_])eval([[:space:]]|$)' "$UNINSTALL_SCRIPT"; then
  fail "scripts/uninstall.sh must not use eval"
fi
ok "scripts/uninstall.sh is executable, passes /bin/bash -n, and contains zero eval"

echo "==> 2. Testing --help and unknown argument rejection"
HELP_OUT="$("$UNINSTALL_SCRIPT" --help)"
for flag in --purge-data --dry-run --yes; do
  case "$HELP_OUT" in
    *"$flag"*) ;;
    *) fail "--help output missing expected flag: ${flag}" ;;
  esac
done
expect_fail "unknown flag --bogus" "$UNINSTALL_SCRIPT" --bogus
ok "--help and unknown flag handling verified"

echo "==> 3. Testing --dry-run and --purge-data --dry-run leave filesystem untouched"
DRY_HOME="${WORK_DIR}/home-dry"
make_fake_home "$DRY_HOME"
STUB_LOG="${WORK_DIR}/dry.log"
STUB_STATE_DIR="${WORK_DIR}/dry-state"
mkdir -p -- "$STUB_STATE_DIR"
: > "$STUB_LOG"

DRY_OUT="$(run_uninstall "$DRY_HOME" "$STUB_LOG" "$STUB_STATE_DIR" --dry-run)"
case "$DRY_OUT" in
  *"[dry-run]"*) ;;
  *) fail "--dry-run output missing [dry-run] markers" ;;
esac

PURGE_DRY_OUT="$(run_uninstall "$DRY_HOME" "$STUB_LOG" "$STUB_STATE_DIR" --purge-data --dry-run)"
case "$PURGE_DRY_OUT" in
  *"keychain"*|*"Keychain"*) ;;
  *) fail "--purge-data --dry-run output missing keychain step" ;;
esac
case "$PURGE_DRY_OUT" in
  *"maker.toml"*) ;;
  *) fail "--purge-data --dry-run output missing maker.toml" ;;
esac

[ -f "${DRY_HOME}/.local/bin/owo-maker" ] || fail "--dry-run modified binary"
[ -f "${DRY_HOME}/.local/libexec/owo-maker" ] || fail "--dry-run modified libexec binary"
[ -f "${DRY_HOME}/.local/share/owo/components/maker.json" ] || fail "--dry-run modified component manifest"
[ -f "${DRY_HOME}/.local/share/owo/components/schemas/maker.schema.json" ] || fail "--dry-run modified component schema"
[ -f "${DRY_HOME}/.local/share/owo/components/ui/maker/index.html" ] || fail "--dry-run modified component ui bundle"
[ -f "${DRY_HOME}/.local/bin/owo-cad-mcp" ] || fail "--dry-run modified legacy owo-cad-mcp"
[ -f "${DRY_HOME}/.config/owo/maker.toml" ] || fail "--dry-run modified maker.toml"
[ -f "${DRY_HOME}/Library/Application Support/owo/maker/control.sock" ] || fail "--dry-run modified control.sock"
[ -f "${DRY_HOME}/Library/Application Support/owo/maker/approvals/card-1.json" ] || fail "--dry-run modified approvals"
[ ! -s "$STUB_LOG" ] || fail "--dry-run invoked mutating external commands: $(cat "$STUB_LOG")"
ok "--dry-run and --purge-data --dry-run left all files and external tools untouched"

echo "==> 4. Testing non-interactive run without --yes fails closed"
NONTTY_HOME="${WORK_DIR}/home-nontty"
make_fake_home "$NONTTY_HOME"
expect_fail "non-TTY live run without --yes" \
  run_uninstall "$NONTTY_HOME" "$STUB_LOG" "$STUB_STATE_DIR" </dev/null
[ -f "${NONTTY_HOME}/.local/bin/owo-maker" ] || fail "refused non-TTY run modified binary"

echo "==> 5. Testing Tier-1 live uninstall (--yes) keeps user config and approvals intact"
T1_HOME="${WORK_DIR}/home-tier1"
make_fake_home "$T1_HOME"
T1_LOG="${WORK_DIR}/tier1.log"
T1_STATE="${WORK_DIR}/tier1-state"
mkdir -p -- "$T1_STATE"
: > "$T1_LOG"

run_uninstall "$T1_HOME" "$T1_LOG" "$T1_STATE" --yes >/dev/null

[ ! -e "${T1_HOME}/.local/bin/owo-maker" ] || fail "Tier-1 did not remove ~/.local/bin/owo-maker"
[ ! -e "${T1_HOME}/.local/libexec/owo-maker" ] || fail "Tier-1 did not remove ~/.local/libexec/owo-maker"
[ ! -e "${T1_HOME}/.local/share/owo/components/maker.json" ] || fail "Tier-1 did not remove ~/.local/share/owo/components/maker.json"
[ ! -e "${T1_HOME}/.local/share/owo/components/schemas/maker.schema.json" ] || fail "Tier-1 did not remove ~/.local/share/owo/components/schemas/maker.schema.json"
[ ! -e "${T1_HOME}/.local/share/owo/components/ui/maker" ] || fail "Tier-1 did not remove ~/.local/share/owo/components/ui/maker"
[ ! -e "${T1_HOME}/.cargo/bin/owo-maker" ] || fail "Tier-1 did not remove ~/.cargo/bin/owo-maker"
[ ! -e "${T1_HOME}/.local/bin/owo-cad-mcp" ] || fail "Tier-1 did not remove ~/.local/bin/owo-cad-mcp"
[ ! -e "${T1_HOME}/.cargo/bin/owo-cad-mcp" ] || fail "Tier-1 did not remove ~/.cargo/bin/owo-cad-mcp"
[ ! -e "${T1_HOME}/Library/Application Support/owo/maker/control.sock" ] || fail "Tier-1 did not remove control.sock"
[ ! -e "${T1_HOME}/Library/Caches/com.owoworkshop.owo-maker" ] || fail "Tier-1 did not remove bundle cache dir"
[ ! -e "${T1_HOME}/Library/Caches/owo-maker" ] || fail "Tier-1 did not remove owo-maker cache dir"
[ ! -e "${T1_HOME}/Library/LaunchAgents/com.owoworkshop.owo-maker.plist" ] || fail "Tier-1 did not remove LaunchAgent plist"
[ ! -e "${T1_HOME}/Library/LaunchAgents/dev.constdecimalserrno.owo-maker.plist" ] || fail "Tier-1 did not remove launchd LaunchAgent plist"

[ -f "${T1_HOME}/.config/owo/maker.toml" ] || fail "Tier-1 must preserve ~/.config/owo/maker.toml"
[ -f "${T1_HOME}/.config/owo/owo.toml" ] || fail "Tier-1 must preserve sibling ~/.config/owo/owo.toml"
[ -f "${T1_HOME}/Library/Application Support/owo/maker/approvals/card-1.json" ] || fail "Tier-1 must preserve approvals data"
[ -f "${T1_HOME}/Library/Application Support/owo/other-product/state.txt" ] || fail "Tier-1 must preserve sibling product dir"
grep -q '^launchctl bootout ' "$T1_LOG" || fail "Tier-1 did not invoke launchctl bootout"
if grep -q '^security ' "$T1_LOG"; then
  fail "Tier-1 must not touch macOS Keychain"
fi
if grep -q '^tccutil ' "$T1_LOG"; then
  fail "Tier-1 must not invoke tccutil"
fi
ok "Tier-1 removed binaries, LaunchAgent, socket, and caches while preserving config and data"

echo "==> 6. Testing Tier-2 live uninstall (--purge-data --yes) Crypto-Shred order and sibling isolation"
T2_HOME="${WORK_DIR}/home-tier2"
make_fake_home "$T2_HOME"
T2_LOG="${WORK_DIR}/tier2.log"
T2_STATE="${WORK_DIR}/tier2-state"
mkdir -p -- "$T2_STATE"
: > "$T2_LOG"

run_uninstall "$T2_HOME" "$T2_LOG" "$T2_STATE" --purge-data --yes >/dev/null

[ ! -e "${T2_HOME}/.local/bin/owo-maker" ] || fail "Tier-2 did not remove ~/.local/bin/owo-maker"
[ ! -e "${T2_HOME}/.local/libexec/owo-maker" ] || fail "Tier-2 did not remove ~/.local/libexec/owo-maker"
[ ! -e "${T2_HOME}/.local/share/owo/components/maker.json" ] || fail "Tier-2 did not remove ~/.local/share/owo/components/maker.json"
[ ! -e "${T2_HOME}/.local/share/owo/components/schemas/maker.schema.json" ] || fail "Tier-2 did not remove ~/.local/share/owo/components/schemas/maker.schema.json"
[ ! -e "${T2_HOME}/.local/share/owo/components/ui/maker" ] || fail "Tier-2 did not remove ~/.local/share/owo/components/ui/maker"
[ ! -e "${T2_HOME}/.local/bin/owo-cad-mcp" ] || fail "Tier-2 did not remove ~/.local/bin/owo-cad-mcp"
[ ! -e "${T2_HOME}/Library/Application Support/owo/maker" ] || fail "Tier-2 did not remove ~/Library/Application Support/owo/maker"
[ ! -e "${T2_HOME}/.config/owo/maker.toml" ] || fail "Tier-2 did not remove ~/.config/owo/maker.toml"

# Sibling isolation: never touch other OwO products or shared owo.toml
[ -f "${T2_HOME}/.config/owo/owo.toml" ] || fail "Tier-2 must preserve sibling ~/.config/owo/owo.toml"
[ -f "${T2_HOME}/Library/Application Support/owo/other-product/state.txt" ] || fail "Tier-2 must preserve sibling product dir"

# Crypto-Shred order: security delete-generic-password MUST run first, tccutil MUST run last
FIRST_CMD="$(head -n 1 "$T2_LOG")"
LAST_CMD="$(tail -n 1 "$T2_LOG")"
case "$FIRST_CMD" in
  "security delete-generic-password "*) ;;
  *) fail "Tier-2 Crypto-Shred violation: first external command was '${FIRST_CMD}', expected 'security delete-generic-password ...'" ;;
esac
case "$LAST_CMD" in
  "tccutil reset All com.owoworkshop.owo-maker") ;;
  *) fail "Tier-2 order violation: last external command was '${LAST_CMD}', expected 'tccutil reset All com.owoworkshop.owo-maker'" ;;
esac

# Keychain non-44 error (e.g. exit 36 locked keychain) MUST fail closed before deleting data
T2_FAIL_HOME="${WORK_DIR}/home-tier2-kc-fail"
make_fake_home "$T2_FAIL_HOME"
T2_FAIL_LOG="${WORK_DIR}/tier2-kc-fail.log"
: > "$T2_FAIL_LOG"
expect_fail "Tier-2 fails closed on Keychain error (exit 36)" \
  env STUB_SECURITY_FAIL_RC=36 HOME="$T2_FAIL_HOME" PATH="${STUB_BIN}:${PATH}" STUB_LOG="$T2_FAIL_LOG" STUB_STATE_DIR="$T2_STATE" OWO_UNINSTALL_HOME_ONLY=1 \
  "$UNINSTALL_SCRIPT" --purge-data --yes
[ -f "${T2_FAIL_HOME}/.config/owo/maker.toml" ] || fail "failed Keychain Crypto-Shred still deleted maker.toml!"
[ -d "${T2_FAIL_HOME}/Library/Application Support/owo/maker" ] || fail "failed Keychain Crypto-Shred still deleted maker dir!"
ok "Tier-2 executed Keychain Crypto-Shred first, failed closed on Keychain error, purged maker data+config, preserved siblings, and ran tccutil last"

echo "==> 7. Testing fail-closed path hygiene and symlink attack defenses"
# 7a. Forbidden HOME and OWO_RUNTIME_DIR values
expect_fail "HOME=/" env HOME="/" OWO_UNINSTALL_HOME_ONLY=1 "$UNINSTALL_SCRIPT" --dry-run
expect_fail "HOME=///" env HOME="///" OWO_UNINSTALL_HOME_ONLY=1 "$UNINSTALL_SCRIPT" --dry-run
expect_fail "HOME=/tmp/fake" env HOME="/tmp/fake" OWO_UNINSTALL_HOME_ONLY=1 "$UNINSTALL_SCRIPT" --dry-run
expect_fail "HOME with .. traversal" env HOME="${WORK_DIR}/../escape" OWO_UNINSTALL_HOME_ONLY=1 "$UNINSTALL_SCRIPT" --dry-run
expect_fail "OWO_RUNTIME_DIR=///" env HOME="$T1_HOME" OWO_RUNTIME_DIR="///" OWO_UNINSTALL_HOME_ONLY=1 "$UNINSTALL_SCRIPT" --dry-run
expect_fail "OWO_RUNTIME_DIR with .. traversal" env HOME="$T1_HOME" OWO_RUNTIME_DIR="${WORK_DIR}/../escape" OWO_UNINSTALL_HOME_ONLY=1 "$UNINSTALL_SCRIPT" --dry-run
expect_fail "OWO_RUNTIME_DIR under /tmp" env HOME="$T1_HOME" OWO_RUNTIME_DIR="/tmp/owo-bad" OWO_UNINSTALL_HOME_ONLY=1 "$UNINSTALL_SCRIPT" --dry-run

# 7b. Trailing-slash symlink bypass on HOME and OWO_RUNTIME_DIR
SYM_VICTIM="${WORK_DIR}/victim"
mkdir -p -- "${SYM_VICTIM}/maker"
printf 'precious\n' > "${SYM_VICTIM}/maker.toml"
printf 'precious\n' > "${SYM_VICTIM}/maker/state.txt"
ln -s -- "$SYM_VICTIM" "${WORK_DIR}/sym-root"

expect_fail "symlinked HOME with trailing slash" \
  run_uninstall "${WORK_DIR}/sym-root/" "$STUB_LOG" "$STUB_STATE_DIR" --purge-data --yes
expect_fail "symlinked OWO_RUNTIME_DIR with trailing slash" \
  env OWO_RUNTIME_DIR="${WORK_DIR}/sym-root/" HOME="$T1_HOME" PATH="${STUB_BIN}:${PATH}" STUB_LOG="$STUB_LOG" STUB_STATE_DIR="$STUB_STATE_DIR" OWO_UNINSTALL_HOME_ONLY=1 \
  "$UNINSTALL_SCRIPT" --purge-data --yes
expect_fail "OWO_RUNTIME_DIR with symlinked ancestor" \
  env OWO_RUNTIME_DIR="${WORK_DIR}/sym-root/maker" HOME="$T1_HOME" PATH="${STUB_BIN}:${PATH}" STUB_LOG="$STUB_LOG" STUB_STATE_DIR="$STUB_STATE_DIR" OWO_UNINSTALL_HOME_ONLY=1 \
  "$UNINSTALL_SCRIPT" --purge-data --yes
[ -f "${SYM_VICTIM}/maker/state.txt" ] || fail "symlinked OWO_RUNTIME_DIR deleted victim!"

# 7c. Symlinked ~/.config/owo pointing outside HOME
SYM_HOME_A="${WORK_DIR}/home-sym-parent"
mkdir -p -- "${SYM_HOME_A}/.config"
ln -s -- "$SYM_VICTIM" "${SYM_HOME_A}/.config/owo"
expect_fail "symlinked ~/.config/owo ancestor (--purge-data --dry-run)" \
  run_uninstall "$SYM_HOME_A" "$STUB_LOG" "$STUB_STATE_DIR" --purge-data --dry-run
expect_fail "symlinked ~/.config/owo ancestor (--purge-data --yes)" \
  run_uninstall "$SYM_HOME_A" "$STUB_LOG" "$STUB_STATE_DIR" --purge-data --yes
[ -f "${SYM_VICTIM}/maker.toml" ] || fail "symlinked parent attack deleted victim file!"

# 7d. Symlinked target file ~/.config/owo/maker.toml
SYM_HOME_B="${WORK_DIR}/home-sym-file"
mkdir -p -- "${SYM_HOME_B}/.config/owo"
ln -s -- "${SYM_VICTIM}/maker.toml" "${SYM_HOME_B}/.config/owo/maker.toml"
expect_fail "symlinked maker.toml target (--purge-data --yes)" \
  run_uninstall "$SYM_HOME_B" "$STUB_LOG" "$STUB_STATE_DIR" --purge-data --yes
[ -f "${SYM_VICTIM}/maker.toml" ] || fail "symlinked target file attack deleted victim file!"

# 7e. Symlinked ~/Library/Application Support/owo/maker directory
SYM_HOME_C="${WORK_DIR}/home-sym-dir"
mkdir -p -- "${SYM_HOME_C}/Library/Application Support/owo"
ln -s -- "$SYM_VICTIM" "${SYM_HOME_C}/Library/Application Support/owo/maker"
expect_fail "symlinked Application Support/owo/maker dir (--purge-data --yes)" \
  run_uninstall "$SYM_HOME_C" "$STUB_LOG" "$STUB_STATE_DIR" --purge-data --yes
[ -f "${SYM_VICTIM}/maker.toml" ] || fail "symlinked dir attack deleted victim dir!"

# 7f. Symlinked ~/.local/bin/owo-maker binary
SYM_HOME_D="${WORK_DIR}/home-sym-bin"
mkdir -p -- "${SYM_HOME_D}/.local/bin"
ln -s -- "${SYM_VICTIM}/maker.toml" "${SYM_HOME_D}/.local/bin/owo-maker"
expect_fail "symlinked ~/.local/bin/owo-maker binary (--yes)" \
  run_uninstall "$SYM_HOME_D" "$STUB_LOG" "$STUB_STATE_DIR" --yes
[ -f "${SYM_VICTIM}/maker.toml" ] || fail "symlinked binary attack deleted victim file!"

# 7g. Symlinked ~/.local/libexec/owo-maker daemon binary
SYM_HOME_E="${WORK_DIR}/home-sym-libexec"
mkdir -p -- "${SYM_HOME_E}/.local/libexec"
ln -s -- "${SYM_VICTIM}/maker.toml" "${SYM_HOME_E}/.local/libexec/owo-maker"
expect_fail "symlinked ~/.local/libexec/owo-maker binary (--yes)" \
  run_uninstall "$SYM_HOME_E" "$STUB_LOG" "$STUB_STATE_DIR" --yes
[ -f "${SYM_VICTIM}/maker.toml" ] || fail "symlinked libexec attack deleted victim file!"

# 7h. Symlinked ~/.local/bin/owo-cad-mcp legacy binary
SYM_HOME_F="${WORK_DIR}/home-sym-legacy"
mkdir -p -- "${SYM_HOME_F}/.local/bin"
ln -s -- "${SYM_VICTIM}/maker.toml" "${SYM_HOME_F}/.local/bin/owo-cad-mcp"
expect_fail "symlinked ~/.local/bin/owo-cad-mcp binary (--yes)" \
  run_uninstall "$SYM_HOME_F" "$STUB_LOG" "$STUB_STATE_DIR" --yes
[ -f "${SYM_VICTIM}/maker.toml" ] || fail "symlinked legacy binary attack deleted victim file!"

# 7i. Symlinked ~/.local/share/owo/components/maker.json component manifest
SYM_HOME_G="${WORK_DIR}/home-sym-manifest"
mkdir -p -- "${SYM_HOME_G}/.local/share/owo/components"
ln -s -- "${SYM_VICTIM}/maker.toml" "${SYM_HOME_G}/.local/share/owo/components/maker.json"
expect_fail "symlinked ~/.local/share/owo/components/maker.json (--yes)" \
  run_uninstall "$SYM_HOME_G" "$STUB_LOG" "$STUB_STATE_DIR" --yes
[ -f "${SYM_VICTIM}/maker.toml" ] || fail "symlinked component manifest attack deleted victim file!"

# 7j. Symlinked ~/.local/share/owo/components/ui/maker bundle dir
SYM_HOME_H="${WORK_DIR}/home-sym-ui"
mkdir -p -- "${SYM_HOME_H}/.local/share/owo/components/ui"
ln -s -- "$SYM_VICTIM" "${SYM_HOME_H}/.local/share/owo/components/ui/maker"
expect_fail "symlinked ~/.local/share/owo/components/ui/maker (--yes)" \
  run_uninstall "$SYM_HOME_H" "$STUB_LOG" "$STUB_STATE_DIR" --yes
[ -f "${SYM_VICTIM}/maker.toml" ] || fail "symlinked component ui dir attack deleted victim file!"

echo "==> ALL UNINSTALL SCRIPT TESTS PASSED"

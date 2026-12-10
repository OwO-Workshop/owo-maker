#!/usr/bin/env bash
# End-to-end tests for release packaging, zero-network Mach-O audit, and Homebrew formula template.
# Compatible with macOS /bin/bash 3.2; never uses /tmp or /private/tmp.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd -P)"

TMP_BASE="${OWO_PACKAGING_TEST_TMPDIR:-${RUNNER_TEMP:-${REPO_ROOT}/.packaging-test-tmp}}"
PROBE="$TMP_BASE"
while [ ! -e "$PROBE" ]; do
  PARENT="$(dirname -- "$PROBE")"
  [ "$PARENT" = "$PROBE" ] && break
  PROBE="$PARENT"
done
RESOLVED_PROBE="$(cd -- "$PROBE" && pwd -P)"
case "$RESOLVED_PROBE" in
  /tmp|/tmp/*|/private/tmp|/private/tmp/*)
    echo "ERROR: OWO_PACKAGING_TEST_TMPDIR must not use /tmp or /private/tmp: ${TMP_BASE}" >&2
    exit 1
    ;;
esac

mkdir -p -- "$TMP_BASE"
umask 077
WORK_DIR="$(mktemp -d "${TMP_BASE%/}/packaging-test.XXXXXX")"

cleanup() {
  if [ -n "${WORK_DIR:-}" ] && [ -e "$WORK_DIR" ]; then
    rm -rf -- "$WORK_DIR"
  fi
  if [ -z "${OWO_PACKAGING_TEST_TMPDIR:-}" ] && [ -z "${RUNNER_TEMP:-}" ]; then
    rmdir "${REPO_ROOT}/.packaging-test-tmp" 2>/dev/null || true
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

echo "==> 1. Checking script syntax (/bin/bash -n)"
for s in \
  "${REPO_ROOT}/scripts/audit-zero-network.sh" \
  "${REPO_ROOT}/scripts/package-release.sh" \
  "${REPO_ROOT}/scripts/test-packaging.sh" \
  "${REPO_ROOT}/scripts/uninstall.sh" \
  "${REPO_ROOT}/scripts/test-uninstall.sh"; do
  [ -x "$s" ] || fail "missing or non-executable script: ${s}"
  /bin/bash -n "$s" || fail "bash -n failed: ${s}"
done
ok "all packaging scripts exist, are executable, and pass bash -n"

echo "==> 2. Testing zero-network audit negative fixtures"
# Fixture A: binary importing forbidden DNS symbol getaddrinfo
cat > "${WORK_DIR}/bad_dns.c" <<'EOF'
#include <netdb.h>
int main(void) {
  struct addrinfo *res = 0;
  return getaddrinfo("localhost", "80", 0, &res);
}
EOF
cc -arch arm64 -o "${WORK_DIR}/bad_dns" "${WORK_DIR}/bad_dns.c"
expect_fail "binary importing getaddrinfo" \
  "${REPO_ROOT}/scripts/audit-zero-network.sh" "${WORK_DIR}/bad_dns"

# Fixture B: binary importing libSystem DNSServiceBrowse (<dns_sd.h>)
cat > "${WORK_DIR}/bad_mdns.c" <<'EOF'
#include <dns_sd.h>
int main(void) {
  DNSServiceRef ref = 0;
  return (int)DNSServiceBrowse(&ref, 0, 0, "_http._tcp", 0, 0, 0);
}
EOF
cc -arch arm64 -o "${WORK_DIR}/bad_mdns" "${WORK_DIR}/bad_mdns.c"
expect_fail "binary importing DNSServiceBrowse (<dns_sd.h>)" \
  "${REPO_ROOT}/scripts/audit-zero-network.sh" "${WORK_DIR}/bad_mdns"

# Fixture C: binary linking forbidden CFNetwork framework
cat > "${WORK_DIR}/bad_cfnet.c" <<'EOF'
int main(void) { return 0; }
EOF
cc -arch arm64 -framework CFNetwork -o "${WORK_DIR}/bad_cfnet" "${WORK_DIR}/bad_cfnet.c"
expect_fail "binary linking CFNetwork.framework" \
  "${REPO_ROOT}/scripts/audit-zero-network.sh" "${WORK_DIR}/bad_cfnet"

# Fixture D: binary signed with forbidden com.apple.security.network.client entitlement
cat > "${WORK_DIR}/bad_ent.c" <<'EOF'
int main(void) { return 0; }
EOF
cat > "${WORK_DIR}/bad_ent.plist" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>com.apple.security.network.client</key>
  <true/>
</dict>
</plist>
EOF
cc -arch arm64 -o "${WORK_DIR}/bad_ent" "${WORK_DIR}/bad_ent.c"
codesign --force --sign - --entitlements "${WORK_DIR}/bad_ent.plist" "${WORK_DIR}/bad_ent" >/dev/null 2>&1
expect_fail "binary carrying com.apple.security.network.client entitlement" \
  "${REPO_ROOT}/scripts/audit-zero-network.sh" "${WORK_DIR}/bad_ent"

echo "==> 3. Testing package-release.sh fail-closed input validation"
expect_fail "package-release.sh rejects /tmp output directory" \
  "${REPO_ROOT}/scripts/package-release.sh" --out-dir "/tmp/owo-maker-forbidden"
expect_fail "package-release.sh rejects empty --version" \
  "${REPO_ROOT}/scripts/package-release.sh" --version "" --out-dir "${WORK_DIR}/dist-empty-ver"
expect_fail "package-release.sh rejects mismatched --version" \
  "${REPO_ROOT}/scripts/package-release.sh" --version "9.9.9" --out-dir "${WORK_DIR}/dist-bad-ver"

echo "==> 4. Running end-to-end release packaging + zero-network audit"
DIST_DIR="${WORK_DIR}/dist"
"${REPO_ROOT}/scripts/package-release.sh" --out-dir "$DIST_DIR"

VERSION="$(awk '/^\[workspace\.package\]/{in_wp=1; next} /^\[/{in_wp=0} in_wp && /^version[[:space:]]*=/{gsub(/.*=[[:space:]]*"|".*/, ""); print; exit}' "${REPO_ROOT}/Cargo.toml")"
[ -n "$VERSION" ] || fail "failed to parse workspace version from Cargo.toml"

TARBALL_NAME="owo-maker-${VERSION}-aarch64-apple-darwin.tar.gz"
TARBALL_PATH="${DIST_DIR}/${TARBALL_NAME}"
SUMS_PATH="${DIST_DIR}/SHA256SUMS.txt"

[ -f "$TARBALL_PATH" ] || fail "expected tarball missing: ${TARBALL_PATH}"
[ -f "$SUMS_PATH" ] || fail "expected SHA256SUMS.txt missing: ${SUMS_PATH}"

(cd -- "$DIST_DIR" && shasum -a 256 -c SHA256SUMS.txt >/dev/null) \
  || fail "shasum -a 256 -c SHA256SUMS.txt failed"
ok "tarball and SHA256SUMS.txt verified (${TARBALL_NAME})"

EXTRACT_DIR="${WORK_DIR}/extract"
mkdir -p -- "$EXTRACT_DIR"
tar -xzf "$TARBALL_PATH" -C "$EXTRACT_DIR"

STAGED_DIR="${EXTRACT_DIR}/owo-maker-${VERSION}-aarch64-apple-darwin"
BIN_PATH="${STAGED_DIR}/libexec/owo-maker"
MANIFEST_PATH="${STAGED_DIR}/share/owo/components/maker.json"
STAGED_SCHEMA_PATH="${STAGED_DIR}/share/owo/components/schemas/maker.schema.json"
STAGED_UI_DIR="${STAGED_DIR}/share/owo/components/ui/maker"
SPEC_MANIFEST_SCHEMA="${REPO_ROOT}/.owo-spec/schemas/v1/component-manifest.schema.json"
SPEC_MAKER_SCHEMA="${REPO_ROOT}/.owo-spec/schemas/v1/maker.schema.json"
PLIST_PATH="${STAGED_DIR}/dev.constdecimalserrno.owo-maker.plist"
UNINSTALL_PATH="${STAGED_DIR}/uninstall.sh"
[ ! -e "${STAGED_DIR}/owo-maker" ] || fail "tarball must not place owo-maker at top level (expected libexec/owo-maker)"
[ -x "$BIN_PATH" ] || fail "extracted daemon binary missing or not executable: ${BIN_PATH}"
[ -f "$MANIFEST_PATH" ] || fail "extracted component manifest missing: ${MANIFEST_PATH}"
[ -f "$STAGED_SCHEMA_PATH" ] || fail "extracted config schema missing: ${STAGED_SCHEMA_PATH}"
for ui_file in index.html maker.css maker.js; do
  [ -f "${STAGED_UI_DIR}/${ui_file}" ] || fail "extracted UI bundle asset missing: ${STAGED_UI_DIR}/${ui_file}"
done
[ -f "$SPEC_MANIFEST_SCHEMA" ] || fail "synced component-manifest schema missing: ${SPEC_MANIFEST_SCHEMA}"
[ -f "$SPEC_MAKER_SCHEMA" ] || fail "synced maker schema missing: ${SPEC_MAKER_SCHEMA}"
[ -f "$PLIST_PATH" ] || fail "extracted launchd plist missing: ${PLIST_PATH}"
[ -x "$UNINSTALL_PATH" ] || fail "extracted uninstall.sh missing or not executable: ${UNINSTALL_PATH}"
/bin/bash -n "$UNINSTALL_PATH" || fail "extracted uninstall.sh failed /bin/bash -n"
DRY_HOME="${WORK_DIR}/dry-home"
mkdir -p -- "$DRY_HOME"
HOME="$DRY_HOME" OWO_UNINSTALL_HOME_ONLY=1 "$UNINSTALL_PATH" --dry-run >/dev/null || fail "extracted uninstall.sh --dry-run failed"
HOME="$DRY_HOME" OWO_UNINSTALL_HOME_ONLY=1 "$UNINSTALL_PATH" --purge-data --dry-run >/dev/null || fail "extracted uninstall.sh --purge-data --dry-run failed"
[ -f "${STAGED_DIR}/LICENSE" ] || fail "extracted LICENSE missing"
[ -f "${STAGED_DIR}/README.md" ] || fail "extracted README.md missing"

VER_OUT="$("$BIN_PATH" --version)"
case "$VER_OUT" in
  *"$VERSION"*) ;;
  *) fail "extracted binary --version mismatch: got '${VER_OUT}', expected '${VERSION}'" ;;
esac
HELP_OUT="$("$BIN_PATH" --help)"
case "$HELP_OUT" in
  *serve*) ;;
  *) fail "extracted daemon binary --help missing 'serve' subcommand" ;;
esac
ok "extracted binary executes --version and --help cleanly"

"${REPO_ROOT}/scripts/audit-zero-network.sh" "$BIN_PATH"
ok "extracted release binary passed zero-network audit"

echo "==> 4b. Validating packaged component manifest against .owo-spec schema and ADR-0014"
python3 - "$SPEC_MANIFEST_SCHEMA" "$MANIFEST_PATH" "$SPEC_MAKER_SCHEMA" "$STAGED_DIR" "$REPO_ROOT" <<'PY'
import json
import pathlib
import re
import sys

schema_path, manifest_path, spec_maker_schema_path, staged_dir, repo_root = (
    pathlib.Path(p) for p in sys.argv[1:6]
)

schema = json.loads(schema_path.read_text(encoding="utf-8"))
manifest_raw = manifest_path.read_text(encoding="utf-8")
manifest = json.loads(manifest_raw)

def resolve_ref(root, ref):
    node = root
    for part in ref[2:].split("/"):
        node = node[part]
    return node

def anchor(pat):
    return pat[:-1] + r"\Z" if pat.endswith("$") and not pat.endswith(r"\$") else pat

def validate(root, sub, inst, path="$"):
    if "$ref" in sub:
        sub = resolve_ref(root, sub["$ref"])
    errs = []
    if "const" in sub and (isinstance(inst, bool) != isinstance(sub["const"], bool) or inst != sub["const"]):
        return [f"{path}: const mismatch"]
    t = sub.get("type")
    if t is not None:
        ok = (
            (t == "object" and isinstance(inst, dict))
            or (t == "string" and isinstance(inst, str))
            or (t == "boolean" and isinstance(inst, bool))
            or (t == "integer" and isinstance(inst, int) and not isinstance(inst, bool))
        )
        if not ok:
            return [f"{path}: type {t}"]
    if "enum" in sub and inst not in sub["enum"]:
        errs.append(f"{path}: enum")
    if isinstance(inst, str):
        if "minLength" in sub and len(inst) < sub["minLength"]:
            errs.append(f"{path}: minLength")
        if "maxLength" in sub and len(inst) > sub["maxLength"]:
            errs.append(f"{path}: maxLength")
        if "pattern" in sub and re.search(anchor(sub["pattern"]), inst) is None:
            errs.append(f"{path}: pattern")
    if isinstance(inst, dict):
        for req in sub.get("required", []):
            if req not in inst:
                errs.append(f"{path}: required {req}")
        props = sub.get("properties", {})
        addl = sub.get("additionalProperties", True)
        for k, v in inst.items():
            if k in props:
                errs.extend(validate(root, props[k], v, f"{path}.{k}"))
            elif addl is False:
                errs.append(f"{path}: additional {k}")
    if "not" in sub and not validate(root, sub["not"], inst, path):
        errs.append(f"{path}: not")
    return errs

# Sanity-check negative cases so validator regressions fail loudly.
bad_traversal = dict(manifest, binary_path="../libexec/owo-maker")
assert validate(schema, schema, bad_traversal), "validator must reject '..' in binary_path"
bad_extra = dict(manifest, unexpected_key="nope")
assert validate(schema, schema, bad_extra), "validator must reject unknown properties"
bad_semver_leading_zero = dict(manifest, protocol_version="02.0.0")
assert validate(schema, schema, bad_semver_leading_zero), "validator must reject leading-zero protocol_version"
bad_semver_prerelease = dict(manifest, min_protocol_version="2.0.0-alpha")
assert validate(schema, schema, bad_semver_prerelease), "validator must reject pre-release min_protocol_version"

errs = validate(schema, schema, manifest)
if errs:
    sys.exit("component manifest failed schema validation: " + "; ".join(errs))

# Canonical Maker identity & purge metadata invariants.
assert manifest["schema_version"] == 1
assert manifest["protocol_version"] == "2.0.0"
assert manifest["min_protocol_version"] == "2.0.0"
assert manifest["service_id"] == "maker"
assert manifest["config_file"] == "maker.toml"
assert manifest["default_policy_tier"] == "read-only"
assert manifest["ui_surface"]["surface"] == "maker"
assert manifest["purge_metadata"] == {
    "runtime_dir": "maker",
    "bundle_id": "com.owoworkshop.owo-maker",
    "keychain_service": "owo-maker",
    "tcc_reset": True,
}
assert manifest["cold_start"] == {
    "kind": "launchd",
    "label": "dev.constdecimalserrno.owo-maker",
}

# ADR-0014 local-only invariant: zero network URLs/URNs or cloud endpoints.
if re.search(r"(https?|wss?|ftp)://|\burn:", manifest_raw, re.IGNORECASE):
    sys.exit("ADR-0014 violation: component manifest contains network URL or URN")

# Verify binary_path and config_schema_path resolution inside the extracted archive.
assert manifest["binary_path"].endswith("/libexec/owo-maker"), manifest["binary_path"]
assert (staged_dir / "libexec" / "owo-maker").is_file()

rel_schema = manifest["config_schema_path"]
resolved_schema = manifest_path.parent / rel_schema
assert resolved_schema.is_file() and not resolved_schema.is_symlink(), f"missing schema: {resolved_schema}"
assert resolved_schema.read_bytes() == spec_maker_schema_path.read_bytes(), "schema bytes differ from .owo-spec"

rel_ui_dir = manifest["ui_surface"]["bundle_dir"]
assert rel_ui_dir == "ui/maker", f"unexpected ui_surface.bundle_dir: {rel_ui_dir!r}"
resolved_ui_dir = manifest_path.parent / rel_ui_dir
assert resolved_ui_dir.is_dir() and not resolved_ui_dir.is_symlink(), f"missing ui bundle dir: {resolved_ui_dir}"
for ui_name in ("index.html", "maker.css", "maker.js"):
    staged_ui = resolved_ui_dir / ui_name
    src_ui = repo_root / "ui" / ui_name
    assert staged_ui.is_file() and not staged_ui.is_symlink(), f"missing ui asset: {staged_ui}"
    assert staged_ui.read_bytes() == src_ui.read_bytes(), f"ui asset bytes differ from ui/{ui_name}"
PY
ok "packaged component manifest validated against .owo-spec schema, ADR-0014, config schema, and UI bundle"

echo "==> 5. Testing Homebrew formula template"
TMPL_PATH="${REPO_ROOT}/packaging/homebrew/owo-maker.rb.tmpl"
[ -f "$TMPL_PATH" ] || fail "missing Homebrew formula template: ${TMPL_PATH}"

TARBALL_SHA="$(awk -v name="$TARBALL_NAME" '$2 == name { print $1; exit }' "$SUMS_PATH")"
[ "${#TARBALL_SHA}" -eq 64 ] || fail "invalid SHA-256 length in SHA256SUMS.txt: '${TARBALL_SHA}'"

RENDERED_FORMULA="${WORK_DIR}/owo-maker.rb"
sed \
  -e "s/__VERSION__/${VERSION}/g" \
  -e "s/__SHA256__/${TARBALL_SHA}/g" \
  "$TMPL_PATH" > "$RENDERED_FORMULA"

if grep -qE '__VERSION__|__SHA256__' "$RENDERED_FORMULA"; then
  fail "rendered formula still contains unreplaced placeholders"
fi

ruby -c "$RENDERED_FORMULA" >/dev/null || fail "rendered Homebrew formula failed ruby -c"
grep -qE '^[[:space:]]*depends_on[[:space:]]+arch:[[:space:]]*:arm64([[:space:]]|$)' "$RENDERED_FORMULA" \
  || fail "formula missing 'depends_on arch: :arm64'"
grep -qE '^[[:space:]]*depends_on[[:space:]]+:macos([[:space:]]|$)' "$RENDERED_FORMULA" \
  || fail "formula missing 'depends_on :macos'"
grep -qE '^[[:space:]]*depends_on[[:space:]]+"(owo-workshop/owo/)?owo"[[:space:]]*$' "$RENDERED_FORMULA" \
  || fail "formula missing shared runtime core dependency ('owo-workshop/owo/owo')"
grep -qE '^[[:space:]]*license[[:space:]]+"Apache-2\.0"[[:space:]]*$' "$RENDERED_FORMULA" \
  || fail "formula missing 'license \"Apache-2.0\"'"
grep -Fq "https://github.com/OwO-Workshop/owo-maker/releases/download/v${VERSION}/${TARBALL_NAME}" "$RENDERED_FORMULA" \
  || fail "formula URL does not match canonical release tarball name"
grep -qE '^[[:space:]]*libexec\.install[[:space:]]+"libexec/owo-maker"[[:space:]]*$' "$RENDERED_FORMULA" \
  || fail "formula missing 'libexec.install \"libexec/owo-maker\"'"
if grep -qE '^[[:space:]]*bin\.install[[:space:]]+' "$RENDERED_FORMULA"; then
  fail "formula must not use bin.install (One-CLI requires libexec/owo-maker)"
fi
grep -qE '^[[:space:]]*refute_path_exists[[:space:]]+bin/"owo-maker"[[:space:]]*$' "$RENDERED_FORMULA" \
  || fail "formula test block missing 'refute_path_exists bin/\"owo-maker\"'"
grep -qE '^[[:space:]]*pkgshare\.install[[:space:]]+"uninstall\.sh"[[:space:]]*$' "$RENDERED_FORMULA" \
  || fail "formula missing 'pkgshare.install \"uninstall.sh\"'"
grep -qE '^[[:space:]]*pkgshare\.install[[:space:]]+"dev\.constdecimalserrno\.owo-maker\.plist"[[:space:]]*$' "$RENDERED_FORMULA" \
  || fail "formula missing 'pkgshare.install \"dev.constdecimalserrno.owo-maker.plist\"'"
grep -qE '^[[:space:]]*\(share/"owo/components"\)\.install[[:space:]]+"share/owo/components/maker\.json"[[:space:]]*$' "$RENDERED_FORMULA" \
  || fail "formula missing '(share/\"owo/components\").install \"share/owo/components/maker.json\"'"
grep -qE '^[[:space:]]*\(share/"owo/components/schemas"\)\.install[[:space:]]+"share/owo/components/schemas/maker\.schema\.json"[[:space:]]*$' "$RENDERED_FORMULA" \
  || fail "formula missing '(share/\"owo/components/schemas\").install \"share/owo/components/schemas/maker.schema.json\"'"
grep -Fq '(share/"owo/components/ui/maker").install(' "$RENDERED_FORMULA" \
  || fail "formula missing '(share/\"owo/components/ui/maker\").install(...)'"
for ui_file in index.html maker.css maker.js; do
  grep -Fq "\"share/owo/components/ui/maker/${ui_file}\"" "$RENDERED_FORMULA" \
    || fail "formula missing UI bundle install entry for share/owo/components/ui/maker/${ui_file}"
done
grep -Fq 'share/"owo/components/maker.json"' "$RENDERED_FORMULA" \
  || fail "formula test block missing share/\"owo/components/maker.json\" verification"
grep -Fq 'manifest["config_schema_path"]' "$RENDERED_FORMULA" \
  || fail "formula test block missing config_schema_path resolution check"
grep -Fq 'manifest.dig("ui_surface", "bundle_dir")' "$RENDERED_FORMULA" \
  || fail "formula test block missing ui_surface.bundle_dir resolution check"

# Zero forced sibling installs (owo-print, owo-mux, owo-speak, owo-macros, owo-hardware)
if grep -E '^[[:space:]]*depends_on[[:space:]]+.*(owo-print|owo-mux|owo-speak|owo-macros|owo-hardware)' "$RENDERED_FORMULA"; then
  fail "formula contains forbidden forced sibling OwO dependency"
fi
# Zero preflight/postflight blocks
if grep -qE '^[[:space:]]*(pre|post)flight[[:space:]]+do' "$RENDERED_FORMULA"; then
  fail "formula contains forbidden preflight/postflight block"
fi

ok "Homebrew formula template rendered, passed ruby -c, and met all policy invariants"
echo "==> ALL PACKAGING & ZERO-NETWORK TESTS PASSED"

#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
cd -- "$ROOT_DIR"

echo "==> Checking mandatory strict CSP in ui/index.html and crates/owo-maker-ui/src/lib.rs"
EXPECTED_META_CSP="default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'"
EXPECTED_HEADER_CSP="${EXPECTED_META_CSP}; frame-ancestors 'none'"

if ! grep -Fq "$EXPECTED_META_CSP" ui/index.html; then
  echo "ERROR: ui/index.html missing mandatory strict CSP meta directive" >&2
  exit 1
fi
if ! grep -Fq "$EXPECTED_HEADER_CSP" crates/owo-maker-ui/src/lib.rs; then
  echo "ERROR: crates/owo-maker-ui/src/lib.rs missing verbatim STRICT_CSP constant" >&2
  exit 1
fi

echo "==> Checking zero external URLs in ui/ assets"
if grep -rnE 'https?://|wss?://|//cdn\.|fonts\.googleapis|unpkg\.com|jsdelivr' ui/index.html ui/maker.css ui/maker.js; then
  echo "ERROR: External URL detected in ui/ WebView assets!" >&2
  exit 1
fi

echo "==> Checking zero inline scripts, inline styles, inline event handlers, or unsafe DOM sinks in ui/"
if grep -rniE '<style([[:space:]]|>)|<script(?![^>]*[[:space:]]src=)|<script[^>]*>[^<[:space:]]|[[:space:]]style=|[[:space:]]on[a-z]+=' ui/index.html 2>/dev/null || \
   grep -rniE '<style([[:space:]]|>)|<script[[:space:]]*>|<script[^>]*>[^<[:space:]]|[[:space:]]style=|[[:space:]]on[a-z]+=' ui/index.html; then
  echo "ERROR: Inline script, inline style, or inline event handler detected in ui/index.html!" >&2
  exit 1
fi
if grep -rnE '\beval\s*\(|new\s+Function\s*\(|\binnerHTML\b|\bouterHTML\b|\binsertAdjacentHTML\b|document\.write\s*\(' ui/maker.js; then
  echo "ERROR: Unsafe CSP/XSS sink detected in ui/maker.js!" >&2
  exit 1
fi

echo "==> Checking 3-tab embedded chrome contract & zero hardcoded hexes in ui/"
if grep -Fq 'data-section="approvals"' ui/index.html || grep -Fq 'maker-theme-select' ui/index.html; then
  echo "ERROR: Removed local Approvals tab or redundant theme switcher found in ui/index.html!" >&2
  exit 1
fi
if ! grep -Fq 'html[data-owo-embedded="true"] .owo-topbar' ui/maker.css || \
   ! grep -Fq 'html[data-owo-embedded="true"] .owo-sidebar' ui/maker.css; then
  echo "ERROR: ui/maker.css missing [data-owo-embedded=\"true\"] chrome collapse rules!" >&2
  exit 1
fi
if grep -rnE '#[0-9a-fA-F]{3,8}\b' ui/maker.css; then
  echo "ERROR: Hardcoded hex color detected in ui/maker.css (must inherit host theme tokens)!" >&2
  exit 1
fi

echo "==> Checking self-hosted .owo-spec/ui-kit/ assets and < 30 KiB font budget"
REQUIRED_ASSETS=(
  ".owo-spec/tokens/tokens.css"
  ".owo-spec/themes/themes.css"
  ".owo-spec/themes/themes.json"
  ".owo-spec/ui-kit/owo-ui.css"
  ".owo-spec/ui-kit/owo-ui.js"
  ".owo-spec/ui-kit/fonts/sub-SpaceGrotesk-700.woff2"
  ".owo-spec/ui-kit/fonts/sub-JetBrainsMono-400.woff2"
  ".owo-spec/ui-kit/fonts/OFL-SpaceGrotesk.txt"
  ".owo-spec/ui-kit/fonts/OFL-JetBrainsMono.txt"
  ".owo-spec/assets/product-icons/svg/owo-maker.svg"
)
if ! grep -Fq 'src="./icons/owo-maker.svg"' ui/index.html; then
  echo "ERROR: ui/index.html must reference canonical ./icons/owo-maker.svg" >&2
  exit 1
fi
if grep -Fq 'owo-line.svg' ui/index.html crates/owo-maker-ui/src/lib.rs; then
  echo "ERROR: placeholder owo-line.svg reference remains in UI sources" >&2
  exit 1
fi
for asset in "${REQUIRED_ASSETS[@]}"; do
  if [ ! -f "$asset" ]; then
    echo "ERROR: Required self-hosted UI asset missing: $asset" >&2
    exit 1
  fi
done

FONT_A_BYTES="$(wc -c < .owo-spec/ui-kit/fonts/sub-SpaceGrotesk-700.woff2 | tr -d ' ')"
FONT_B_BYTES="$(wc -c < .owo-spec/ui-kit/fonts/sub-JetBrainsMono-400.woff2 | tr -d ' ')"
FONT_TOTAL="$((FONT_A_BYTES + FONT_B_BYTES))"
if [ "$FONT_TOTAL" -gt 30720 ]; then
  echo "ERROR: Self-hosted UI fonts exceed 30 KiB budget (${FONT_TOTAL} B > 30720 B)" >&2
  exit 1
fi

echo "==> Running mock Service RPC WebView rendering tests"
if ! command -v node >/dev/null 2>&1; then
  echo "ERROR: node is required to run ui/tests/maker.test.mjs" >&2
  exit 1
fi
node --test ui/tests/maker.test.mjs

echo "==> UI asset & CSP lint passed (fonts=${FONT_TOTAL} B)"

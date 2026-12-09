# OwO Maker (`OwO-Workshop/owo-maker`) — Agent Rules

Part of **The OwO Line** (`OwO-Workshop`). The master charter, policies, product design docs, schemas, themes, and UI kit synced into `.owo-spec/` (`CHARTER.md`, `policies/security.md`, `policies/apple-silicon-performance.md`, `products/owo-maker.md`, `schemas/v1/maker.schema.json`, `schemas/v1/mcp-policy.schema.json`, `themes/`, `ui-kit/`) are binding — never hand-edit `.owo-spec/`.

## Non-Negotiable Core Pillars

1. **100% Free & Open Source Forever (`Apache-2.0`, No-CLA):** Zero telemetry, zero analytics, zero cloud CAD/ECAD/fab uploads, zero phone-home.
2. **Security-Focused to a Fault (Fail Closed) & `ADR-0014` Local-Only Invariants:**
   - **Strictly Local-Only / Zero-Network Zone B1 Runtime (`ADR-0014`):** `local_only = true` and `dfm.allow_cloud_upload = false` are hard `const` invariants in `.owo-spec/schemas/v1/maker.schema.json` and `mcp-policy.schema.json`. Zero proprietary cloud-tethered CAD/ECAD tools (no Autodesk Fusion 360, no EAGLE, no cloud URNs, no remote fab quote/upload APIs). Zone B1 runtime binaries hold zero network entitlements and zero HTTP, TLS, or raw-socket client crates (enforced by `deny.toml`).
   - **Pillar 5 MCP Governance (`owo_maker_*`):** Exposes local `0600` `AF_UNIX` Service RPC v1 (`~/Library/Application Support/owo/maker/control.sock`, verified with `getpeereid()` + `LOCAL_PEERTOKEN`). `services.maker.mode` defaults to `read-only`; inspections, ERC/DRC, offline DFM checks, and staged build outputs run per tier, while overwriting frozen baseline CAD/ECAD sources or `~/.config/owo/maker.toml` MUST resolve to `prompt-user` (`allow_unapproved_writes = false`), staging a 1-click human Micro-Approval Card in `owo ui maker` / `OwO Mux`.
   - **Zero Shell Injection & Path Hygiene:** Invoke local FOSS tools (`uv` / `build123d`, `kicad-cli`, `blender`, optional `freecad`) via explicit `std::process::Command` argv arrays (zero `sh -c`, zero `eval`, zero shell interpolation), enforce bounded timeouts, and reject `..` traversal, NUL bytes, and symlink escapes on all workspace and export paths.
   - **Zero Secrets in TOML:** `~/.config/owo/maker.toml` (`0600`, validated against `.owo-spec/schemas/v1/maker.schema.json`) holds non-secret local toolchain settings only.
   - **Zero `.unwrap()`, `.expect()`, or `panic!()`:** Enforced across all workspace and test targets via `[workspace.lints.clippy]`. Every `unsafe` block must document its invariants in a `// SAFETY:` block.
   - **`ADR-0002` privacy gate:** Strictly `constdecimalserrno` / `OwO-Workshop` identity; zero absolute local user/volume paths, Tailscale CGNAT IPs, or secret prefixes in tracked files.
3. **Apple Silicon M-Series Macs Only (`aarch64-apple-darwin`) + Max Performance:** Native `arm64` Rust (`edition = "2024"`, `-C target-cpu=apple-m1`, LTO, `panic = "abort"`), Apple Silicon Metal GPU rendering in `Blender 5.2.1 LTS`, and on-demand local WebView UI (`owo ui maker` / `OwO Mux` `--surface maker`) — zero standalone desktop `.app` or Electron bloat.

## Workspace Components

- `crates/owo-cad-core`: Core domain types, geometry/fabrication schemas, and validation invariants.
- `crates/owo-cad-fs`: Fail-closed filesystem, path-confinement, and atomic staging utilities (`0700`/`0600`, symlink and traversal rejection).
- `crates/owo-mcad-bridge`: Headless `build123d` (Python B-Rep on OpenCASCADE `arm64` via `uv`) runner for analytic `.step` builds, `±0.001 mm` regression tests, and OCCT `.intersect() == 0` checks.
- `crates/owo-kicad-compiler`: Headless `KiCad 10` (`kicad-cli`) runner for ERC/DRC, Jobsets, Gerbers, Excellon drills, BOM, CPL, and 3D PCB `.step` exports.
- `crates/owo-blender-bridge`: Headless `Blender 5.2.1 LTS` Metal GPU runner for BVH clearance audits, 4K renders, and `.glb` Digital Twin exports.
- `crates/owo-fab-pack`: Offline DFM rule engine and fabrication package verifier (PCBWay, JLCPCB, OSH Park, generic) with zero cloud uploads.
- `crates/owo-route`: Deterministic pure-Rust 3-stage octilinear PCB router, `layout.lock.json` generator, and KiCad 10 emitter.
- `crates/owo-cad-mcp`: Internal library crate providing the 12-tool CAD/ECAD/MCAD/Blender/PCBWay/Bambu schema registry and `LocalCadBackend` (no standalone binary).
- `crates/owo-maker-config`: Strict `~/.config/owo/maker.toml` (`0600`) loader and schema validator enforcing `local_only = true` and `dfm.allow_cloud_upload = false`.
- `crates/owo-maker-ipc`: Pillar 5 `owo_maker_*` Service RPC v1 (`control.sock`), `owo-ctl/v1` (`owod.sock`) daemon loop, fail-closed `mcp-policy.toml` loader, and Micro-Approval Card staging.
- `crates/owo-maker-ui`: Local WebView UI asset/bridge helpers for `owo ui maker` (`health`, `runs`, `config`, `approvals`).
- `crates/owo-maker-cli`: Headless `arm64` daemon binary (`libexec/owo-maker`, `serve` only); user-facing commands route through One-CLI (`owo maker <action>`, `owo mcp --service maker`, `owo ui maker`).
- `.owo-spec/`: Read-only synced mirror of `OwO-Workshop/owo-spec` verified in CI (`check-owo-spec.yml`).

## Verification Commands

- `cargo fmt --check`
- `cargo clippy --workspace --all-targets --locked -- -D warnings`
- `cargo test --workspace --locked`
- `cargo deny --locked check`
- `./scripts/lint-ui.sh`
- `./scripts/test-packaging.sh`
- `./scripts/test-uninstall.sh`
- `pytest python/tests/`

## Ticket Runbook

- **Deploy:** local macOS `arm64` daemon binary (`libexec/owo-maker`, packaged via `scripts/package-release.sh` and installed via Homebrew `libexec.install`; no remote deploy)
- **Merge deploys:** no
- **Deploy window / freeze:** none
- **Shared code & critical path:** `deny.toml`, `.cargo/config.toml`, `rust-toolchain.toml`, `.github/workflows/`
- **Merge level:** Free rein (`OwO-Workshop/*`, per `RULE-013`)
- **Confirmed expected outages:** none

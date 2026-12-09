# `owo-cad-mcp` (Internal Library Crate)

Internal Rust 2024 library crate powering the `libexec/owo-maker` daemon (`crates/owo-maker-cli` + `crates/owo-maker-ipc`) for offline **OwO** hardware design compilation, verification, rendering, and fabrication packaging (`ADR-0014`, `ADR-0015`).

Targets native Apple Silicon macOS (`aarch64-apple-darwin`) and wires all 7 offline hardware crates (`owo-cad-fs`, `owo-cad-core`, `owo-kicad-compiler`, `owo-route`, `owo-mcad-bridge`, `owo-blender-bridge`, `owo-fab-pack`) behind one 12-tool schema registry and shared dispatcher (`dispatch_tool_call` + `LocalCadBackend`) — zero `rmcp`, zero `tokio`/async runtime, zero network crates, zero cloud telemetry.

> **One-CLI entrypoints:** `owo-cad-mcp` is a library-only internal crate with no standalone binary. Invoke Maker tools through the unified OwO CLI (`owo maker <action>`), MCP proxy (`owo mcp --service maker`), or WebView (`owo ui maker`).

## Composable 12-Tool Surface

Every tool sets `openWorldHint: false` and enforces recursive `additionalProperties: false` schema validation:

| # | Tool | Mode | Backend Crate(s) | Purpose |
|---:|---|---|---|---|
| 1 | `cad_status` | Read | `owo-cad-fs` + toolchain probes | Inspect staging root, KiCad 10, `uv`/`build123d`, Blender 5.2, optional `BambuStudio`, and `hardware/release-gates.toml` |
| 2 | `ecad_inspect` | Read | `owo-cad-core` | Parse KiCad 10 schematics/PCBs and run the OwO 7-Rule schematic & PCB linter |
| 3 | `ecad_test_connections` | Read | `owo-cad-core` + `owo-kicad-compiler` | Evaluate declarative `connectivity-tests.toml` circuit invariants and optional headless `kicad-cli sch erc` |
| 4 | `ecad_route` | Write | `owo-route` | Run pure-Rust 3-stage octilinear PCB routing and emit `layout.lock.json` + KiCad 10 project files |
| 5 | `ecad_check_drc` | Read / Write (`save_board: true`) | `owo-kicad-compiler` + `owo-cad-core` | Run headless `kicad-cli pcb drc` (on an isolated temp copy when `save_board: false`; blocked in `--read-only` if `save_board: true`) + optional 7-Rule lint |
| 6 | `ecad_export` | Write | `owo-kicad-compiler` | Refill zones (`RefilledBoard` witness) and export Gerbers, STEP, GLB, PDFs, BOM, POS, stats, IPC-D-356, renders, or PCBWay CAM |
| 7 | `mcad_build` | Write | `owo-mcad-bridge` | Build OwO Terminal or OwO Pad `build123d` single-body `.step`, `.stl`, and 2D CNC `.pdf` outputs |
| 8 | `mcad_inspect` | Read | `owo-mcad-bridge` | Inspect a STEP B-Rep solid and/or run pairwise OpenCASCADE `.intersect()` clash checks |
| 9 | `blender_verify` | Read | `owo-blender-bridge` | Run read-only headless Blender 5.2 datum checks, BVH collision matrix, USB-C plug sweeps, and `bmesh` manifold/wall audits |
| 10 | `blender_render` | Write | `owo-blender-bridge` | Run headless Blender 5.2 macro QC PNG renders, OwO Studio `.glb` Digital Twin exports, and mm-scaled `.stl` handoffs |
| 11 | `fab_pack_pcbway` | Write | `owo-fab-pack` | Enforce Gate 1 `#22`, ECAD pre-flight, MPN banlist, Black & Gold finish, 1:1 CPL parity, SHA-256 manifest, and `validate_pcbway_package.py` |
| 12 | `fab_pack_bambu` | Write | `owo-fab-pack` | Run headless Blender printability gates, build a Bambu Lab `.3mf` + `.step` plate, optionally slice, and emit a SHA-256 manifest |

## Environment Variables & Staging

- `OWO_CAD_TMPDIR` -> `OWO_TMP_DIR` -> `RUNNER_TEMP` -> `<workspace>/.owo-cad-tmp`: staging root resolution order (`owo-cad-fs`; `/tmp` and `/private/tmp` are rejected fail-closed).
- `OWO_KICAD_CLI`: optional explicit path override for `kicad-cli` 10.x.
- `OWO_BLENDER_BIN`: optional explicit path override for Blender 5.2+ LTS.
- `BAMBU_STUDIO_CLI`: optional explicit path override for `BambuStudio` CLI.

## Testing

```bash
cargo test -p owo-cad-mcp --locked
```

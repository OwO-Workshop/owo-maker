# OwO-Workshop / `owo-maker`

**OwO Maker** is a **Layer 2** standalone, 100% local FOSS Apple Silicon (`aarch64-apple-darwin`) CAD, ECAD, 3D visual, and offline DFM fabrication toolkit & MCP server in **The OwO Line**.

Extracted from [`OwO-Workshop/owo-hardware`](https://github.com/OwO-Workshop/owo-hardware) as part of the Option A+D architecture, `owo-maker` owns the generic `ADR-0014` local hardware design & verification pipeline so `owo-hardware` stays strictly focused on physical desk products (**OwO Terminal** and **OwO Pad**).

## Scope (`ADR-0014` Local FOSS Only)

- **MCAD:** `build123d` (Python B-Rep on OpenCASCADE `arm64` via `uv`) + optional FreeCAD `1.1.4` — analytic `.step` builds, `±0.001 mm` regression tests, exact OCCT `.intersect() == 0` interference checks, and 2D CNC PDF drawings.
- **ECAD:** `KiCad 10` (`kicad-cli` native `arm64`) — headless ERC/DRC, Jobsets, Gerbers, Excellon drills, BOM, CPL, and native 3D PCB `.step` export.
- **Visuals & Digital Twin:** `Blender 5.2.1 LTS` (Apple Silicon Metal GPU) — headless BVH clearance audits, 4K renders, and `.glb` Digital Twin exports.
- **Offline DFM:** Local rule-based PCBWay / JLCPCB / OSH Park / generic checks with **zero cloud fab uploads** (`dfm.allow_cloud_upload = false`).
- **3-Surface UI, One-CLI & Mandatory MCP (Pillar 5):** Headless `libexec/owo-maker` daemon serving local `0600` `AF_UNIX` Service RPC v1 (`control.sock`) and `owo-ctl/v1` (`owod.sock`), invoked exclusively through One-CLI (`owo maker <action>`), MCP proxy (`owo mcp --service maker` / `owo mcp --profile maker`), and WebView (`owo ui maker` / `OwO Mux` `--surface maker`).

## Persona Suite & Core Dependency

- **Persona Suite:** **OwO Maker** (`owo-maker`, [`owo-print`](https://github.com/OwO-Workshop/owo-print), + official Figma MCP directly with no wrapper).
- **Shared Core:** `depends_on "owo"` ([`owo-control`](https://github.com/OwO-Workshop/owo-control)) in Homebrew; zero forced installs of sibling products (`owo-print`, `owo-mux`, etc. remain 100% optional).
- **Daemon Binary:** `libexec/owo-maker` (installed out of `$PATH` by Homebrew; started on demand via `launchd` `OwoMakerControlSocket`).
- **Config:** `~/.config/owo/maker.toml` (`0600`, validated against `.owo-spec/schemas/v1/maker.schema.json`).
- **Control Socket:** `~/Library/Application Support/owo/maker/control.sock` (`0600`, `getpeereid()` + `LOCAL_PEERTOKEN`).

## Canonical Spec

See [`.owo-spec/products/owo-maker.md`](.owo-spec/products/owo-maker.md) and [`.owo-spec/CHARTER.md`](.owo-spec/CHARTER.md) for the full product design doc, threat model, and enforceable engineering charter.

## License

Apache-2.0 — see [LICENSE](LICENSE). No CLA (Inbound = Outbound); see [CONTRIBUTING.md](CONTRIBUTING.md).

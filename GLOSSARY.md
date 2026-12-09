# OwO Maker

100% local, FOSS Apple Silicon (`aarch64-apple-darwin`) MCAD, ECAD, 3D visual, and offline DFM fabrication toolkit & Pillar 5 MCP server (`owo_maker_*`) in **The OwO Line**.

## Language

**MCAD**:
Mechanical Computer-Aided Design executed locally on Apple Silicon via `build123d` (Python B-Rep on OpenCASCADE `arm64` wheels via `uv`) and optional FreeCAD `1.1.4`, producing analytic `.step` solids, `±0.001 mm` baseline regression tests, exact OCCT `.intersect() == 0` interference checks, and 2D CNC PDF drawings.
_Avoid_: Cloud CAD, Fusion 360, mesh-only CAD, OpenSCAD

**ECAD**:
Electronic Computer-Aided Design executed locally via native `arm64` `KiCad 10` and headless `kicad-cli`, covering ERC/DRC, Jobsets, Gerbers, Excellon drills, BOM, CPL, and native 3D PCB `.step` export into MCAD.
_Avoid_: Cloud ECAD, EAGLE, remote PCB service

**DFM**:
Design for Manufacturing verification executed 100% offline against local fab rule profiles (PCBWay, JLCPCB, OSH Park, generic) to check wall thickness, clearances, drills, and Gerber/BOM/CPL packages with `dfm.allow_cloud_upload = false` and zero remote fab uploads.
_Avoid_: Cloud quote check, fab upload, remote DFM API

**Digital Twin**:
A deterministic, locally generated 3D visual model (`.glb` asset and 4K Apple Silicon Metal renders produced headlessly by `Blender 5.2.1 LTS`) combining MCAD enclosure geometry and ECAD PCB models for BVH clearance audits and `owo ui` / static web inspection.
_Avoid_: Cloud render, preview mockup, external 3D viewer

**Service RPC v1**:
The local `0600` `AF_UNIX` Unix domain socket protocol (`~/Library/Application Support/owo/maker/control.sock`, authenticated via `getpeereid()` + `LOCAL_PEERTOKEN`) served by the headless `libexec/owo-maker` daemon alongside `owo-ctl/v1` (`owod.sock`), exposing `owo_maker_*` tools through One-CLI (`owo maker <action>`), `owo mcp --service maker`, `owo mcp --profile maker`, and `owo ui maker`.
_Avoid_: HTTP API, local web server, TCP RPC, standalone `owo-maker` CLI subcommands

**Micro-Approval Card**:
The mandatory Pillar 5 1-click human confirmation card rendered in `owo ui maker` (or `OwO Mux` `--surface maker`) whenever a `prompt-user` MCP tool requests a trust-boundary write (such as overwriting frozen baseline CAD/ECAD sources or `~/.config/owo/maker.toml`), failing closed on cancel or `Escape`.
_Avoid_: Confirmation popup, warning dialog, bypass flag

# OwO CAD MCP (`owo-cad-mcp`)

Zero-network, zero-GUI, Apache-2.0-licensed Rust 2024 Model Context Protocol (MCP) stdio server and single-binary CLI for offline **OwO** hardware design compilation, verification, rendering, and fabrication packaging (`ADR-0014`, `ADR-0015`).

Targets native Apple Silicon macOS (`aarch64-apple-darwin`) and unifies all 7 offline hardware crates (`owo-cad-fs`, `owo-cad-core`, `owo-kicad-compiler`, `owo-route`, `owo-mcad-bridge`, `owo-blender-bridge`, `owo-fab-pack`) behind one hand-rolled synchronous JSON-RPC 2.0 stdio transport and one shared 12-tool dispatcher — zero `rmcp`, zero `tokio`/async runtime, zero network crates, zero cloud telemetry.

## Build Once Locally

Requires Rust `1.98.0` (`aarch64-apple-darwin`, pinned in `hardware/cad-mcp/rust-toolchain.toml`). Local hardware tools (`kicad-cli` 10.x, `uv` + `build123d`, `Blender 5.2+ LTS`, optional `BambuStudio` CLI) are probed offline on demand.

```bash
git clone https://github.com/OwO-Workshop/owo-hardware.git
cd owo-hardware/hardware/cad-mcp
cargo build --release -p owo-cad-mcp --locked
```

This produces `owo-hardware/hardware/cad-mcp/target/aarch64-apple-darwin/release/owo-cad-mcp`. Replace `/path/to/owo-hardware` below with your checkout path.

## Single-Binary CLI Reference

The CLI and MCP stdio server share one tool schema registry, one `--read-only` policy gate, and one execution dispatcher:

```bash
# Default mode: synchronous JSON-RPC 2.0 stdio MCP server
owo-cad-mcp [--workspace <dir>] [--read-only]

# Probe local staging root, KiCad 10, uv/build123d, Blender 5.2, BambuStudio, and release-gates.toml
owo-cad-mcp doctor [--workspace <dir>] [--json]

# List active tools from the single schema registry (12 full, 6 read-capable with --read-only)
owo-cad-mcp tools [--read-only] [--json]

# Invoke any tool through the exact same policy + schema validation + handler as MCP tools/call
owo-cad-mcp call <tool_name> [--json '{...}'] [--workspace <dir>] [--read-only]
```

Quick verification after building:

```bash
./hardware/cad-mcp/target/aarch64-apple-darwin/release/owo-cad-mcp tools --json
./hardware/cad-mcp/target/aarch64-apple-darwin/release/owo-cad-mcp doctor --workspace . --json
```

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

## Client Setup (8 MCP Clients)

Register under the client key **`owo-cad`** so it coexists cleanly alongside **`owo-terminal`** (`host/mcp/`, live USB hardware control). Pass `--read-only` to any client args list to expose only read-capable inspection/verification tools and block writes with `READ_ONLY_MODE`.

### 1. Claude Code

```bash
claude mcp add owo-cad -- /path/to/owo-hardware/hardware/cad-mcp/target/aarch64-apple-darwin/release/owo-cad-mcp --workspace /path/to/owo-hardware
```

Read-only inspection profile (`--read-only` example):

```bash
claude mcp add owo-cad-ro -- /path/to/owo-hardware/hardware/cad-mcp/target/aarch64-apple-darwin/release/owo-cad-mcp --workspace /path/to/owo-hardware --read-only
```

### 2. Antigravity (`agy`)

Add to `~/.gemini/antigravity/mcp_config.json`:

```json
{
  "mcpServers": {
    "owo-cad": {
      "command": "/path/to/owo-hardware/hardware/cad-mcp/target/aarch64-apple-darwin/release/owo-cad-mcp",
      "args": ["--workspace", "/path/to/owo-hardware"]
    }
  }
}
```

### 3. OpenAI Codex CLI

Add to `~/.codex/config.toml`:

```toml
[mcp_servers.owo-cad]
command = "/path/to/owo-hardware/hardware/cad-mcp/target/aarch64-apple-darwin/release/owo-cad-mcp"
args = ["--workspace", "/path/to/owo-hardware"]
```

### 4. OpenCode

Add to `opencode.json` (project root or `~/.config/opencode/opencode.json`):

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "owo-cad": {
      "type": "local",
      "command": [
        "/path/to/owo-hardware/hardware/cad-mcp/target/aarch64-apple-darwin/release/owo-cad-mcp",
        "--workspace",
        "/path/to/owo-hardware"
      ],
      "enabled": true
    }
  }
}
```

### 5. Cursor

Add to `.cursor/mcp.json` (project) or `~/.cursor/mcp.json` (global):

```json
{
  "mcpServers": {
    "owo-cad": {
      "command": "/path/to/owo-hardware/hardware/cad-mcp/target/aarch64-apple-darwin/release/owo-cad-mcp",
      "args": ["--workspace", "/path/to/owo-hardware"]
    }
  }
}
```

### 6. Windsurf

Add to `~/.codeium/windsurf/mcp_config.json`:

```json
{
  "mcpServers": {
    "owo-cad": {
      "command": "/path/to/owo-hardware/hardware/cad-mcp/target/aarch64-apple-darwin/release/owo-cad-mcp",
      "args": ["--workspace", "/path/to/owo-hardware"]
    }
  }
}
```

### 7. Zed

Add to `~/.config/zed/settings.json`:

```json
{
  "context_servers": {
    "owo-cad": {
      "command": {
        "path": "/path/to/owo-hardware/hardware/cad-mcp/target/aarch64-apple-darwin/release/owo-cad-mcp",
        "args": ["--workspace", "/path/to/owo-hardware"]
      }
    }
  }
}
```

### 8. Goose

Add to `~/.config/goose/config.yaml`:

```yaml
extensions:
  owo-cad:
    name: OwO CAD MCP
    type: stdio
    cmd: /path/to/owo-hardware/hardware/cad-mcp/target/aarch64-apple-darwin/release/owo-cad-mcp
    args:
      - --workspace
      - /path/to/owo-hardware
    enabled: true
```

### Any Other Stdio MCP Client

Point any MCP client at the local stdio binary `/path/to/owo-hardware/hardware/cad-mcp/target/aarch64-apple-darwin/release/owo-cad-mcp` with arguments `["--workspace", "/path/to/owo-hardware"]` (append `"--read-only"` for inspection-only sessions). No API keys, OAuth tokens, or outbound network access are needed.

## Coexistence: `owo-cad` vs `owo-terminal`

Both MCP servers live in this repository with strictly non-overlapping names, keys, runtimes, and responsibilities (`ADR-0015`):

| Dimension | `owo-cad` (`hardware/cad-mcp/`) | `owo-terminal` (`host/mcp/`) |
|---|---|---|
| **Client Key** | `owo-cad` | `owo-terminal` |
| **Binary / Entrypoint** | `owo-cad-mcp` (native Rust 2024 `arm64`) | `node host/mcp/dist/cli.js` (`@owo-workshop/mcp`) |
| **`serverInfo.name`** | `owo-cad-mcp` | `owo-terminal-mcp` |
| **Domain** | Offline ECAD/MCAD/Blender/PCBWay/Bambu compilation & verification | Live USB CDC-ACM Wire Protocol v1 control of physical OwO Terminal |
| **Tools** | 12 CAD/ECAD/MCAD/fab tools (`cad_*`, `ecad_*`, `mcad_*`, `blender_*`, `fab_pack_*`) | 6 live device tools (`set_avatar_state`, `play_foley`, `set_ambient_rgb`, `show_status_card`, `clear_card`, `get_terminal_status`) |
| **Network Access** | Strictly zero-network (`cargo-deny` + `Cargo.lock` guard) | Strictly zero-network (local USB serial only) |

## Environment Variables & Staging

- `OWO_CAD_TMPDIR` -> `OWO_TMP_DIR` -> `RUNNER_TEMP` -> `<workspace>/.owo-cad-tmp`: staging root resolution order (`owo-cad-fs`; `/tmp` and `/private/tmp` are rejected fail-closed).
- `OWO_KICAD_CLI`: optional explicit path override for `kicad-cli` 10.x.
- `OWO_BLENDER_BIN`: optional explicit path override for Blender 5.2+ LTS.
- `BAMBU_STUDIO_CLI`: optional explicit path override for `BambuStudio` CLI.

## Development & CI

```bash
./hardware/cad-mcp/scripts/ci.sh
```

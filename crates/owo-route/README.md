# `owo-route`

Pure-Rust, zero-network, `#![forbid(unsafe_code)]` 3-stage octilinear PCB router and deterministic `layout.lock.json` generator for the OwO CAD MCP workspace (`ADR-0011`, `ADR-0012`, `ADR-0014`, `ADR-0015`).

## Responsibilities & Seams

- **Declarative `layout.toml` Schema (`spec`):** Fail-closed parser and validator enforcing PCBWay 4-layer DFM minimums (`>= 0.10 mm` track/clearance, `>= 0.30 mm` drill/edge, `>= 0.10 mm` annular ring), non-overlapping locked courtyards, pad bounds, keepout exclusions, and exclusion of `In1.Cu` (`L2`) from signal routing.
- **3-Stage Octilinear A* + PathFinder Router (`router`, `obstacles`, `diff_pair`):**
  - **Stage 1 (Frozen):** Clips `In1.Cu` `GND` and `In2.Cu` power/ground zones strictly outside keepouts, places short decoupling/return vias, and freezes Stage 1 copper.
  - **Stage 2 (Frozen):** Routes coupled `90 Ohm` differential pairs (`0.24/0.15 mm` on `F.Cu`) with exact `135 deg` miter offsets and `45 deg` octilinear trombone skew matching (`<= max_skew_mm`) plus high-speed buses, freezing Stage 2 copper.
  - **Stage 3:** Routes remaining low-speed IOs via deterministic (`BTreeMap`/`BTreeSet`) negotiated-congestion PathFinder rip-up and reroute with strictly `>= 135 deg` interior corners (`0` right-angle bends), post-route collinear merging, and redundant-via pruning.
- **Deterministic Lockfile & Replay (`lockfile`, `sha256`):** Emits sorted `layout.lock.json` with `layout_toml_sha256` and routing metrics (`min_bend_angle_deg`, `max_diff_pair_skew_mm`, `iterations`), replaying unchanged Stage 1/2 routes verbatim across Stage 3 edits.
- **KiCad 10 Emission & Validation (`design_builder`, `emit`):** Synthesizes matched `DesignIr` via `owo-cad-core`, enforces `0` OwO 7-Rule lint errors, enriches `.kicad_pro` with `net_settings`, and writes artifacts atomically through `owo-cad-fs`.

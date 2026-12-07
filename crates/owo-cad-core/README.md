# `owo-cad-core`

Pure-Rust, zero-network, `#![forbid(unsafe_code)]` ECAD domain engine for the OwO CAD MCP workspace (`ADR-0015`).

## Responsibilities

- **KiCad 10 S-Expression AST (`sexpr`):** Deterministic lexer, parser with 1-based line/column spans, and canonical pretty-printer.
- **Deterministic UUIDv5 (`uuid5`):** Pure-Rust RFC 4122 UUIDv5 generator matching KiCad 10 schematic/PCB instance paths (`/<root>/<inst>`).
- **Shared ECAD IR & Canonical Emitter (`ir`, `emit`):** Synthesizes matched `.kicad_sch` (`20250114`), `.kicad_pcb` (`20260206`), `.kicad_sym` (`20251024`), `.kicad_mod` (`20260206`), `.kicad_pro`, `.kicad_dru`, and `${KIPRJMOD}` library tables with round-trip parsing.
- **Declarative `connectivity-tests.toml` Engine (`connectivity`):** Evaluates all 11 circuit-invariant rule families against `DesignIr` or parsed KiCad netlists.
- **OwO 7-Rule Linter (`linter`):** Structured JSON-serializable `LintReport` enforcing `AGENTS.md` Schematic & PCB Layout Guiding Rules 1–7.

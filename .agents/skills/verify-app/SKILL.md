---
name: verify-app
description: >-
  Run SkellyCode's deterministic runtime verification driver against the real
  CLI binary and live stdio MCP server to prove end-to-end indexing, navigation,
  annotations, hooks, diagnostics, and static MCP tool contracts.
---

# Verify App — SkellyCode Runtime Verification

Proves the real compiled `skellycode` binary (CLI + `stdio` MCP server) works end-to-end against an isolated temporary fixture repository with `SKELLYCODE_OFFLINE=1`, `HF_HUB_OFFLINE=1`, and ephemeral `SKELLYCODE_CACHE_DIR` / `SKELLYCODE_DATA_DIR` (zero writes to `~`, zero network egress).

## Surface, Start & Cleanup

- **Primary surface:** Rust CLI (`skellycode`) and `stdio` JSON-RPC MCP server (`skellycode mcp`).
- **Build/locate binary:** When `--bin` is omitted, the driver runs `cargo build --locked -p skellycode-cli` (incremental no-op when unchanged) and executes `$CARGO_TARGET_DIR/debug/skellycode` (default `target/debug/skellycode`), or accepts `--bin <path>`.
- **Cleanup:** Every subprocess (including the live `skellycode mcp` stdio server) is tracked by exact `Popen` handle and terminated cleanly in `finally` (never `pkill -f`). Temporary fixture repos and caches are deleted on exit.

## Feature Map

| Feature | User Entry Point | Driver Check | Expected Evidence |
| :--- | :--- | :--- | :--- |
| `index` | `skellycode index --root <repo>` | Cold + warm no-op index on temp Git fixture | `INDEXED`, `graph.db` created in temp cache, zero `.skellycode/` in repo |
| `overview` | `skellycode overview --root <repo>` (`--json`) | Compact + JSON atlas output | `[tier1]` scale label + `<untrusted_repo_data>` framing + fixture modules/symbols + valid JSON |
| `search` | `skellycode search "<query>" --root <repo>` | Code-aware `snake_case`/`camelCase` query | Expected symbol/file hits returned |
| `traverse` | `skellycode traverse <entity> --root <repo>` | Bidirectional bounded graph traversal | Cross-file caller/callee edges returned |
| `bridge` | `skellycode bridge --from A --to B --root <repo>` | Cross-subsystem concept bridge | Connected path or shared substrate output |
| `annotate` | `skellycode annotate <id> --summary ...` | Local note write + secret/`<private>` redaction | Secret redacted, note in `SKELLYCODE_DATA_DIR`, zero repo files, visible in `overview` |
| `doctor` | `skellycode doctor --root <repo>` | Read-only diagnostics on fixture | Exit `0`, `[OK]` lines, zero filesystem mutations |
| `models` | `skellycode models status` | Offline zero-egress status check | `offline_mode: true`, zero-egress policy reported |
| `hook` | `skellycode hook` (stdin JSON) | `SessionStart` + `PostToolUse` payloads | Valid JSON stdout (`injectSteps` on start, `{}` on edit) |
| `mcp` | `skellycode mcp --root <repo> --allowed-root <repo>` | Live JSON-RPC `initialize` → `tools/list` → `tools/call` | Exact 5 static `skelly_*` tools + live `skelly_overview` and `skelly_search` results |

## Running Verification

```bash
# Full runtime smoke suite (all 10 CLI + MCP features)
python3 .agents/skills/verify-app/scripts/verify.py --all

# Single feature check (optional explicit release binary)
python3 .agents/skills/verify-app/scripts/verify.py --feature mcp --bin ./target/release/skellycode
```

Ephemeral run logs are written to `$XDG_RUNTIME_DIR/verify-skellycode/last-run.log` (or `<tempdir>/verify-skellycode-<uid>/last-run.log`, never committed).

## Maintenance Rule

Whenever a PR adds, renames, or changes a user-visible CLI subcommand, MCP tool, or hook contract, update the affected row in this Feature Map and its matching check in `.agents/skills/verify-app/scripts/verify.py` in the same PR.

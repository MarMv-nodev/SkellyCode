---
name: codeatlas
description: >-
  Use when navigating, orienting in, or mapping an unfamiliar or large codebase,
  tracing symbol callers/callees/dependencies, or recording durable architectural
  domain notes for a project. Works via MCP tools or identical `codeatlas` CLI commands.
---

# CodeAtlas Workflow

Use CodeAtlas to understand project architecture with minimal context tokens instead of grepping blindly across large trees.

## Default Navigation Loop

1. **Orient first (`map_overview` / `codeatlas overview`):**
   - Get the repo scale tier, language mix, directory/module tree, and any existing or `[STALE]` semantic annotations.
2. **Locate concepts & symbols (`map_search` / `codeatlas search`):**
   - Query domain concepts, identifiers, or filenames. CodeAtlas splits `camelCase`/`snake_case` and ranks exact symbols + semantic notes highest.
3. **Trace relationships (`map_traverse` / `codeatlas traverse`):**
   - Inspect incoming callers/importers or outgoing callees/imports with bounded hops and confidence markers (`resolved_ast`, `heuristic_name`).
4. **Bridge across distant subsystems (`map_bridge` / `codeatlas bridge`):**
   - For multi-subsystem feature requests (e.g., connecting vehicle speed to grass deformation), pass both concept anchors (`from_queries` and `to_queries`). Returns hub-damped paths across code, events, and shaders — or the nearest shared architectural substrate when no link exists yet.
5. **Optionally annotate what you learn (`map_annotate` / `codeatlas annotate`):**
   - When you uncover the real architectural purpose of a directory, file, or key symbol, save a concise 1–3 sentence summary + domain tags (including bilingual aliases if helpful).
   - Never include secrets or credentials; CodeAtlas also strips `<private>...</private>` blocks and obvious tokens automatically.
   - If a previously saved annotation shows `[STALE]`, re-verify the code and refresh it with `map_annotate`.

## Project Modes

- **Solo (default):** Notes live locally under `~/.local/share/codeatlas/projects/<project-id>/` with zero files added to the repository.
- **Team (`codeatlas mode team`):** Migrates/writes compact Markdown+YAML domain notes under `.codeatlas/domains/` for Git sharing while keeping `graph.db` strictly local in `~/.cache/codeatlas/`.
- **Health check (`codeatlas doctor`):** Strictly read-only diagnostics for SQLite WAL, filesystem safety, and harness wiring.

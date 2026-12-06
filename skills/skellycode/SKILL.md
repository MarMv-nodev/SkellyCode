---
name: skellycode
description: >-
  Use when navigating, orienting in, or mapping an unfamiliar or large codebase,
  tracing symbol callers/callees/dependencies, or recording durable architectural
  domain notes for a project. Works via MCP tools or identical `skellycode` CLI commands.
---

# SkellyCode Workflow

Use SkellyCode to understand project architecture with minimal context tokens instead of grepping blindly across large trees.

## Default Navigation Loop

> **MCP tip:** Always pass `project_root` set to the active workspace's absolute path when calling `skelly_*` MCP tools (plugin MCP servers start inside the plugin directory, not the workspace).

1. **Orient first (`skelly_overview` / `skellycode overview`):**
   - Get the repo scale tier, language mix, directory/module tree, and any existing or `[STALE]` semantic annotations.
2. **Locate concepts & symbols (`skelly_search` / `skellycode search`):**
   - Query domain concepts, identifiers, or filenames. SkellyCode splits `camelCase`/`snake_case` and ranks exact symbols + semantic notes highest.
3. **Trace relationships (`skelly_traverse` / `skellycode traverse`):**
   - Inspect incoming callers/importers or outgoing callees/imports with bounded hops and confidence markers (`resolved_ast`, `heuristic_name`).
4. **Bridge across distant subsystems (`skelly_bridge` / `skellycode bridge`):**
   - For multi-subsystem feature requests (e.g., connecting vehicle speed to grass deformation), pass both concept anchors (`from_queries` and `to_queries`). Returns hub-damped paths across code, events, and shaders — or the nearest shared architectural substrate when no link exists yet.
5. **Keep architectural domain notes current (`skelly_annotate` / `skellycode annotate`):**
   - Whenever you inspect or modify a module with a `[STALE]` note, or uncover/change a subsystem's real architectural purpose or invariants, save or refresh a concise 1–3 sentence summary + domain tags (including bilingual aliases if helpful).
   - Never include secrets or credentials; SkellyCode strips `<private>...</private>` blocks and obvious tokens automatically.
   - The structural graph (`graph.db`) refreshes automatically on `SessionStart`, file-edit `PostToolUse` hooks, kernel `inotify` inside the MCP server, and every CLI query.
6. **On-demand visualization ONLY when requested (`skelly_view` / `skellycode view`):**
   - Off by default (zero visual clutter). When the user asks to *visualize* the map:
     - Desktop/local: `skelly_view(format="html")` generates a self-contained offline interactive ELK.js + SVG viewer.
     - GitHub/chat summary: `skelly_view(format="mermaid")` emits a bounded vertical `flowchart TD` (≤ 25 nodes).
     - Mobile/remote phone preview: run `skellycode view --serve --allow-host <your-node>.ts.net` (binds `127.0.0.1:7878`, pair with `tailscale serve --bg 7878` or IDE port-forwarding).
   - Projects may opt into automatic HTML refreshes by setting `visual.auto_update = true` in `config.toml`.

## Project Modes

- **Solo (default):** Notes live locally under `~/.local/share/skellycode/projects/<project-id>/` with zero files added to the repository.
- **Team (`skellycode mode team`):** Migrates/writes compact Markdown+YAML domain notes under `.skellycode/domains/` for Git sharing while keeping `graph.db` strictly local in `~/.cache/skellycode/`.
- **Health check (`skellycode doctor`):** Strictly read-only diagnostics for SQLite WAL, filesystem safety, and harness wiring.

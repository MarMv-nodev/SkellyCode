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

## Local-Only Storage, OS Profiles & Diagnostics

- **100% Local & Individual:** Structural caches (`graph.db`) live under `~/.cache/skellycode/` and domain notes live under `~/.local/share/skellycode/projects/<project-id>/` with zero files added to repositories.
- **Opt-in Linux OS Profile (`--profile <name>`):** When a workspace is configured as an OS profile anchor (`skellycode mcp --allowed-root <anchor> --profile <name>` or CLI `--profile <name>`), use `skelly_overview`/`skelly_search`/`skelly_traverse`/`skelly_bridge` for **declarative** config relationships (units, `.desktop`, `dconf` keyfiles/locks, `gschema.xml`, symlinks, shebang scripts). Use live OS tools (`systemctl status`, `journalctl`, `dconf read`, `gsettings`, `rpm -q`, `gdbus introspect`, `gresource list`, `$XDG_CURRENT_DESKTOP`) for runtime state, binary bundles, or unindexed values (e.g. `/etc/os-release` image metadata vs. active session). Manual-mode profiles never auto-reindex; refresh explicitly with `skellycode index --profile <name>`, or pipe optional runtime snapshots (keys/states only, never running OS commands from SkellyCode) with `... | skellycode profile import-snapshot <name> --kind <systemd-system-units|systemd-user-units|gnome-extensions|packages|dconf> --from -` and remove them with `skellycode profile clear-snapshots <name> [--kind <kind>]`.
- **Health check (`skellycode doctor`):** Strictly read-only diagnostics for SQLite WAL, filesystem safety, OS profiles (`--profile <name>`), and harness wiring.

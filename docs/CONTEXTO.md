# Contexto del Proyecto — CodeAtlas

## 1. Propósito y alcance

**CodeAtlas** es un motor políglota de grafos de código y navegación arquitectónica en Rust diseñado primero para agentes de programación IA (agnóstico al harness: **Antigravity**, **Codex CLI**, **Claude Code**, **Pi**), con bajo consumo de RAM en portátiles modestos, aislamiento estricto por proyecto/worktree y visualización humana estrictamente bajo demanda (`visual.auto_update = false`).

Objetivo central: evitar que los agentes desperdicien tokens haciendo `grep` masivos o scripts ad hoc, ofreciendo 6 operaciones ortogonales idénticas vía CLI y MCP (`overview`, `search`, `traverse`, `bridge`, `annotate`, `view`).

---

## 2. Estructura del repositorio y responsabilidades

- **`crates/codeatlas-core`**: núcleo del motor.
  - Identidad portable de proyecto sin subprocesos `git` en estado estable (`identity.rs`).
  - Almacén SQLite WAL + FTS5 **schema v4** (`store.rs`), modelo compartido (`model.rs`), tokenizador `camelCase`/`snake_case` (`tokenizer.rs`).
  - Redacción automática de secretos y bloques `<private>...</private>` (`redact.rs`).
  - Persistencia de anotaciones en 3 capas (`notes.rs`) y sincronización privada multi-máquina **CodeAtlas Vault** con merge determinista por reloj de Lamport (`vault.rs`).
  - Embeddings locales opcionales en Rust puro (`minishlab/potion-base-8M`) + Reciprocal Rank Fusion para repos Tier 2 (`embeddings.rs`).
- **`crates/codeatlas-parse`**: indexación y resolución estática (**parser v6**).
  - Descubrimiento respetando `.gitignore` (`indexer.rs`), clasificación de 13 lenguajes + configs/infra/shaders (`languages.rs`).
  - Extracción AST con Tree-sitter (`treesitter.rs`) incluyendo visibilidad (`is_public`) y detección de tests (`is_test`), además de parsers nativos para `Cargo.toml`, `package.json`, TOML, JSON, YAML, Markdown, `Dockerfile` y shaders HLSL/GLSL/WGSL (`config_parse.rs`).
  - Resolución de imports por workspace/módulo y resolución de llamadas acotada por imports (`resolver.rs`).
  - Indexado incremental con poda de aristas internas colgantes y sanación de referencias entre archivos al añadir, renombrar o borrar módulos (`indexer.rs`).
- **`crates/codeatlas-graph`**: analítica y localización entre subsistemas.
  - `TransientGraph` sobre `petgraph`: PageRank en CSR, $k$-core, anclaje estricto de subsistemas y penalización de nodos de test (`analytics.rs`).
  - `bridge`: Dijkstra amortiguado por hubs para conectar conceptos distantes (código, eventos, env, shaders) o proponer el sustrato arquitectónico compartido más cercano (`bridge.rs`).
- **`crates/codeatlas-view` + `viewer/`**: visualización bajo demanda.
  - Proyección determinista en 4 etapas: filtrado de canales cross-subsystem, exclusión de `[dev-dependencies]` y archivos de test del backbone de producción, condensación SCC + reducción transitiva, y clasificación de roles/dock (`lib.rs`).
  - Renderizado Mermaid vertical (`flowchart TD`, ≤ 25 nodos) y HTML autocontenido offline con **ELK.js** (Blob Web Worker) + SVG puro (`viewer/src/app.js`).
- **`crates/codeatlas-cli`**: punto de entrada y superficie operativa.
  - CLI `clap` (`main.rs`), servidor MCP `stdio` (`mcp.rs`) y `Streamable HTTP` seguro con guardrails `Origin` 403 y `Bearer` 401 (`http_mcp.rs`).
  - Caché de sesión caliente `RepoSessionCache` con `DirWatcher` (`inotify` en Linux) y manejo de hooks de ciclo de vida (`ops.rs`).
  - Instalación/desinstalación transaccional con respaldo y rollback automático (`setup.rs`) y diagnóstico solo-lectura (`doctor.rs`).
- **`skills/codeatlas/SKILL.md`**: skill canónica embebida en el binario para todos los harnesses.
- **`.devcontainer/` y `devcontainer-feature/codeatlas/`**: soporte para Dev Containers / Codespaces.

---

## 3. Modelo de datos, persistencia e invariantes clave

- **Esquema SQLite v4 (`user_version = 4`, `PARSER_VERSION = "6"`):**
  - `nodes` almacena `is_test` e `is_public` explícitos; `search_fts.rowid` está ligado 1:1 a `nodes.rowid` para borrados $O(\log N)$.
  - `dir:*` calcula hashes recursivos por subárbol con límite de ruta exacto (`path = ?1 OR path LIKE '?1/%'`) para que editar archivos anidados marque `[STALE]` a sus directorios padre.
  - `finalize_index` y `apply_incremental_update` podan aristas internas colgantes (`file:%`, `sym:%`) cuyos destinos ya no existan en `nodes`.
- **Identidad y aislamiento estricto:**
  - Prioridad de `project_id`: `explicit_override` (`.codeatlas/project.toml` o `git config codeatlas.projectId`) → `remote_url` normalizada → `root_commit` (cacheado en `~/.cache/codeatlas/root-commits/` para 0 subprocesos `git` en estado estable) → `local_git_ulid` → `local_dir_hash`.
  - Caché derivada siempre fuera de Git: `~/.cache/codeatlas/projects/<project-id>/worktrees/<wt-hash>/graph.db`, con detección `statfs(2)` para relocalizar automáticamente fuera de NFS/SMB/FUSE/9P.
  - Anotaciones en 3 capas superpuestas: **Solo Local** (`~/.local/share/codeatlas/`), **CodeAtlas Vault** (`~/.local/share/codeatlas/vault/`) y **Team Shared** (`.codeatlas/domains/`).
- **Decisiones de fidelidad del grafo (y alternativas descartadas):**
  - **Anclaje de subsistemas:** todos los símbolos (`type`, `callable`) permanecen en el subsistema de su archivo definidor. *Descartado:* propagación de etiquetas libre sobre símbolos, porque arrastraba funciones de `codeatlas-cli`/`codeatlas-parse` hacia `codeatlas-core` por densidad de llamadas.
  - **Ranking de tests separado de PageRank:** se usa `is_test` explícito y factor `0.15x` en analítica. *Descartado:* heurística `rank_score <= 0.30` en `search`, porque tras normalizar PageRank penalizaba ~95% de funciones de producción.
  - **Imports Rust internos:** se resuelven módulos hermanos (`pub use store::...`), `self::`, `crate::` y `super::` sin emitir `ext:import:` para rutas internas. *Descartado:* emitir el texto crudo de `use ...` como nodo externo.
  - **Backbone de producción limpio:** `[dev-dependencies]` (`configures` entre archivos) y archivos `is_test` pasan a capa `detail` para no falsear dependencias entre crates ni romper la reducción transitiva.

---

## 4. Automatización del mapa de agentes y harnesses

### Flujo de actualización automática
1. **Inicio de sesión (`SessionStart`):** `codeatlas hook` procesa todos los `workspacePaths` (reconociendo también subcarpetas dentro de repos Git), refresca `graph.db` (o delega a un proceso en segundo plano `codeatlas index --root ...` si el repo es frío y supera 600 archivos) e inyecta un aviso compacto vía `injectSteps` con `project_root`, tier y notas `[STALE]`. En carpetas no-código devuelve `{}`.
2. **Edición de archivos (`PostToolUse`):** refresca silenciosamente (`{}`) al ejecutarse herramientas de escritura/edición en Antigravity CLI e IDE (`write_file`, `edit_file`, `write_to_file`, `replace_file_content`, `multi_replace_file_content`).
3. **Consultas MCP (`RepoSessionCache`):** crea `DirWatcher` (`inotify`) *antes* de indexar para evitar ventanas de pérdida de eventos, marca `watcher_exceeded` si el repo supera 2048 directorios, invalida explícitamente en `annotate_cached` (evitando la limitación de `PRAGMA data_version` en la misma conexión SQLite) y monitorea `config.toml` en `annotations_fingerprint`.
4. **Consultas CLI:** cada subcomando ejecuta `open_and_refresh` con caché de `mtime`/tamaño segura frente a *racy-git*.
5. **Guarda de `project_root` en MCP:** si el servidor arranca con CWD dentro del directorio del plugin y falta `project_root`, falla explícitamente pidiéndolo en vez de indexar la carpeta del plugin.

### Integración por harness (`codeatlas setup <harness>`)

| Harness | Config MCP | Reglas siempre activas | Skill | Hooks |
| :--- | :--- | :--- | :--- | :--- |
| **Antigravity** | `~/.gemini/config/plugins/codeatlas/mcp_config.json` | `plugins/codeatlas/rules/AGENTS.md` | `plugins/codeatlas/skills/codeatlas/SKILL.md` | `plugins/codeatlas/hooks.json` (`SessionStart` 15s + `PostToolUse` 10s) |
| **Codex CLI** | `~/.codex/config.toml` | `~/.codex/AGENTS.md` (bloque marcado) | `~/.codex/skills/codeatlas/SKILL.md` | — |
| **Claude Code** | `~/.claude.json` | `~/.claude/CLAUDE.md` (bloque marcado) | `~/.claude/skills/codeatlas/SKILL.md` | — |
| **Pi** | `~/.pi/agent/mcp.json` | — | `~/.pi/agent/skills/codeatlas/SKILL.md` | — |

`codeatlas doctor` audita en modo solo-lectura binario, FS de caché, estado de `graph.db` + notas activas/stale, Vault y todos los archivos del harness (incluyendo existencia del binario referenciado en `hooks.json`).

---

## 5. Estado actual (2026-12-01)

- **Versión:** `0.1.0` (binario release instalado en `~/.local/bin/codeatlas` y plugin Antigravity actualizado vía `codeatlas setup antigravity`).
- **Ramas:** cambios integrados en `main` mediante fast-forward desde el worktree `agent_map_automation_check` (worktree conservado a petición del usuario).
- **Verificación:** `cargo test --workspace` (**48/48 tests en verde**, 0 warnings), `codeatlas doctor` en `[OK]` completo y dogfooding activo con **6 notas de dominio activas / 0 stale** en `~/.local/share/codeatlas/` (`codeatlas-core`, `codeatlas-parse`, `codeatlas-graph`, `codeatlas-view`, `codeatlas-cli`, `viewer`).

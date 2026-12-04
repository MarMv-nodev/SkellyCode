# Contexto del Proyecto — CodeAtlas

## 1. Propósito y alcance

**CodeAtlas** es un motor políglota de grafos de código y navegación arquitectónica en Rust diseñado primero para agentes de programación IA (agnóstico al harness: **Antigravity**, **Codex CLI**, **Claude Code**, **Pi**), con bajo consumo de RAM en portátiles modestos, aislamiento estricto por proyecto/worktree y visualización humana estrictamente bajo demanda (`visual.auto_update = false`).

Objetivo central: evitar que los agentes desperdicien tokens haciendo `grep` masivos o scripts ad hoc, ofreciendo 6 operaciones ortogonales idénticas vía CLI y MCP (`overview`, `search`, `traverse`, `bridge`, `annotate`, `view`).

---

## 2. Estructura del repositorio y responsabilidades

- **`crates/codeatlas-core`**: núcleo del motor.
  - Identidad portable de proyecto sin subprocesos `git` en estado estable (`identity.rs`).
  - Almacén SQLite WAL + FTS5 **schema v5** (`store.rs`, sin índices redundantes `idx_edges_src`/`idx_edges_kind`, con índice parcial `idx_edges_ext_imports`), modelo compartido (`model.rs`, `subsystem_of` para monorepos masivos), tokenizador `camelCase`/`snake_case` (`tokenizer.rs`).
  - Redacción automática de secretos y bloques `<private>...</private>` (`redact.rs`).
  - Persistencia de anotaciones en 3 capas (`notes.rs`) y sincronización privada multi-máquina **CodeAtlas Vault** con merge determinista por reloj de Lamport (`vault.rs`).
  - Embeddings locales opcionales en Rust puro (`minishlab/potion-base-8M`) con caché en proceso (`load_or_download_cached`), similitud coseno zero-alloc sobre BLOBs LE (`cosine_similarity_le_bytes`) y Reciprocal Rank Fusion filtrada por `scope`/`kind`/`is_test` para repos Tier 2 (`embeddings.rs`).
- **`crates/codeatlas-parse`**: indexación y resolución estática (**parser v7**).
  - Descubrimiento respetando `.gitignore` y excluyendo `vendor/`, `thirdparty/`, `third_party/` (`indexer.rs`), clasificación de 13 lenguajes + configs/infra/shaders (`languages.rs`).
  - Extracción AST iterativa sin riesgo de stack-overflow ni pánicos UTF-8 con Tree-sitter (`treesitter.rs`) incluyendo visibilidad (`is_public`) y detección de tests (`is_test`), además de parsers nativos para `Cargo.toml`, `package.json`, TOML, JSON, YAML, Markdown, `Dockerfile` y shaders HLSL/GLSL/WGSL (`config_parse.rs`).
  - Resolución de imports por workspace/módulo (incluyendo TS NodeNext/ESM `.js`→`.ts`, `tsconfig.json` JSONC y multi-`go.mod`) y resolución de llamadas acotada por imports con `GENERIC_CALLS` ampliado y bloqueo de llamadas producción→test (`resolver.rs`).
  - Carga masiva en frío streaming en 2 pasos (bloques de 4,000 archivos con candidatos internados por `file_idx`) e indexado incremental con poda de aristas colgantes y sanación entre archivos (`indexer.rs`).
- **`crates/codeatlas-graph`**: analítica y localización entre subsistemas.
  - Analítica CSR compacta en memoria sin `DiGraph`/`String` por arista (PageRank, $k$-core, persistencia por `rowid` SQLite y penalización `0.15x` en nodos de test) (`analytics.rs`).
  - `bridge`: `TransientGraph` compacto (`BridgeNodeLite` + `CompactEdge` de 2 bytes), selección de anclas producción-primero y Dijkstra amortiguado por hubs (`bridge.rs`).
- **`crates/codeatlas-view` + `viewer/`**: visualización bajo demanda.
  - Proyección determinista en 4 etapas: filtrado de canales cross-subsystem, exclusión de `[dev-dependencies]` y archivos de test del backbone de producción, priorización de archivos de producción y acotado de aristas serializadas en HTML, condensación SCC + reducción transitiva, y clasificación de roles/dock (`lib.rs`).
  - Renderizado Mermaid vertical (`flowchart TD`, ≤ 25 nodos) y HTML autocontenido offline con **ELK.js** (Blob Web Worker) + SVG puro (`viewer/src/app.js`).
- **`crates/codeatlas-cli`**: punto de entrada y superficie operativa.
  - CLI `clap` (`main.rs`), servidor MCP `stdio` (`mcp.rs`) y `Streamable HTTP` seguro con guardrails `Origin` 403 y `Bearer` 401 (`http_mcp.rs`).
  - Caché de sesión caliente `RepoSessionCache` con `DirWatcher` dinámico (`inotify` hasta 8,192 dirs según `max_user_watches`, preservando cachés en no-ops), `IndexLock` (`flock`) no bloqueante para hooks y analítica incremental diferida en repos Tier 2 (`ops.rs`).
  - Instalación/desinstalación transaccional con respaldo y rollback automático (`setup.rs`) y diagnóstico solo-lectura (`doctor.rs`).
- **`skills/codeatlas/SKILL.md`**: skill canónica embebida en el binario para todos los harnesses.
- **`.devcontainer/` y `devcontainer-feature/codeatlas/`**: soporte para Dev Containers / Codespaces.

---

## 3. Modelo de datos, persistencia e invariantes clave

- **Esquema SQLite v5 (`user_version = 5`, `PARSER_VERSION = "7"`):**
  - `nodes` almacena `is_test` e `is_public` explícitos; `search_fts.rowid` está ligado 1:1 a `nodes.rowid` para borrados $O(\log N)$. `edges` omite `idx_edges_src` (redundante con PK `(src_id, dst_id, kind)`) y usa índice parcial `idx_edges_ext_imports`.
  - `dir:*` calcula hashes recursivos por subárbol con límite de ruta exacto (`path = ?1 OR path LIKE '?1/%'`) para que editar archivos anidados marque `[STALE]` a sus directorios padre. En repos grandes (`total_dirs > max_dirs` sin outlines), `overview` agrega por módulo arquitectónico (`subsystem_of`) priorizando módulos de código y directorios anotados sobre dotdirs/tests.
  - `finalize_index` y `apply_incremental_update` podan aristas internas colgantes (`file:%`, `sym:%`) cuyos destinos ya no existan en `nodes`. `traverse` acota lecturas por nodo y evita expandir mega-hubs (`in_degree > 250`) a profundidad 2+.
- **Identidad y aislamiento estricto:**
  - Prioridad de `project_id`: `explicit_override` (`.codeatlas/project.toml` o `git config codeatlas.projectId`) → `remote_url` normalizada → `root_commit` (cacheado en `~/.cache/codeatlas/root-commits/` para 0 subprocesos `git` en estado estable) → `local_git_ulid` → `local_dir_hash`.
  - Caché derivada siempre fuera de Git: `~/.cache/codeatlas/projects/<project-id>/worktrees/<wt-hash>/graph.db`, con detección `statfs(2)` para relocalizar automáticamente fuera de NFS/SMB/FUSE/9P.
  - Anotaciones en 3 capas superpuestas: **Solo Local** (`~/.local/share/codeatlas/`), **CodeAtlas Vault** (`~/.local/share/codeatlas/vault/`) y **Team Shared** (`.codeatlas/domains/`).
- **Escalado adaptativo (Tier 0 / 1 / 2) y búsqueda híbrida con embeddings locales (`embeddings.rs`):**
  - **Tier 0 (`< 100` archivos):** SQLite WAL + *outlines* automáticos de símbolos públicos por archivo (~1–2k tokens); **0 MB** de embeddings descargados.
  - **Tier 1 (`100 – 5,000` archivos):** SQLite WAL + FTS5 BM25 consciente de código + analítica CSR compacta; **0 MB** de embeddings descargados.
  - **Tier 2 (`> 5,000` archivos):** carga masiva streaming en 2 pasos + descarga única bajo demanda en `~/.cache/codeatlas/models/` de un modelo estático Model2Vec en Rust puro (`minishlab/potion-base-8M`, 29.5 MB, `gated=False`), gobernado por `embeddings = "auto" | "on" | "off"` en `config.toml` (`"auto"` solo activa en Tier 2).
  - **Tarjetas semánticas y RRF:** cada archivo genera una tarjeta compacta (`path` + top 12 símbolos ordenados por `rank_score` + anotaciones de dominio, limpiando tokens de extensión), sincronizada en lotes de 2,000 con poda de archivos eliminados. `LocalEmbedder` queda cacheado en proceso (`load_or_download_cached`), `vector_search` calcula similitud coseno zero-alloc sobre BLOBs `f32` LE (`sim > 0.08`), aplica estrictamente `--scope`, omite vectores de archivo cuando `--kind != file` y penaliza `is_test` (`0.35x`) antes de fusionar con BM25 vía Reciprocal Rank Fusion (`RRF_K = 60.0`).
- **Decisiones arquitectónicas y alternativas descartadas:**
  - **Embeddings estáticos Model2Vec en Rust puro vs. Google EmbeddingGemma 2 (270M texto/código):**
    - *Elegido hoy:* `minishlab/potion-base-8M` en ~165 líneas de Rust puro (WordPiece + lookup en `model.safetensors` + promedio L2; cero C++, cero ONNX/`llama.cpp`, 29.5 MB, **~1.8 s** para embeber 41,841 archivos de `rust-lang/rust` en CPU i5-8250U).
    - *Por qué se descartó EmbeddingGemma 2 por archivo como default:* aunque EmbeddingGemma 2 corre muy bien en móviles para consultas individuales (~15–50 ms con NPU/GPU móvil), indexar 40k+ archivos en una CPU portátil modesta sin GPU tomaría ~15–35 min y exigiría un runtime C++ (`ort`/ONNX Runtime o `llama.cpp`), rompiendo el invariante de binario Rust puro cero-C++.
    - *Ruta de evolución (punto medio velocidad + calidad código + español, verificada en HuggingFace):*
      1. **`minishlab/potion-code-16M-v2`** (31.0 MB `F16`, WordPiece `##`, 63.5k tokens, destilado de `CodeRankEmbed` sobre 1.2M pares CornStack; CoIR **39.08 / 43.36 híbrido** frente a ~25–31 de `potion-base-*`, e incluye vocabulario español frecuente; solo requiere decodificación `F16` en Rust puro).
      2. **Destilación/fine-tuning Model2Vec sobre `google/embeddinggemma-2` (`model2vec` + `tokenlearn`)** con vocabulario ES+EN+Código (~64k–100k tokens × 256d en `F16` ≈ 32–50 MB), acercando la calidad bilingüe/código de Gemma a velocidad estática (~25k archivos/s) sin C++.
      3. Modelos estáticos multilingües existentes como perfiles opcionales configurables en `config.toml` (`minishlab/potion-multilingual-128M` Unigram `▁`, 100+ idiomas; `sentence-transformers/static-similarity-mrl-multilingual-v1` WordPiece MRL).
  - **Anclaje de subsistemas:** todos los símbolos (`type`, `callable`) permanecen en el subsistema de su archivo definidor. *Descartado:* propagación de etiquetas libre sobre símbolos, porque arrastraba funciones de `codeatlas-cli`/`codeatlas-parse` hacia `codeatlas-core` por densidad de llamadas.
  - **Ranking de tests separado de PageRank:** se usa `is_test` explícito y factor `0.15x` en analítica. *Descartado:* heurística `rank_score <= 0.30` en `search`, porque tras normalizar PageRank penalizaba ~95% de funciones de producción.
  - **Imports Rust internos:** se resuelven módulos hermanos (`pub use store::...`), `self::`, `crate::` y `super::` sin emitir `ext:import:` para rutas internas. *Descartado:* emitir el texto crudo de `use ...` como nodo externo.
  - **Backbone de producción limpio:** `[dev-dependencies]` (`configures` entre archivos) y archivos `is_test` pasan a capa `detail` para no falsear dependencias entre crates ni romper la reducción transitiva.

---

## 4. Automatización del mapa de agentes y harnesses

### Flujo de actualización automática
1. **Inicio de sesión (`SessionStart`):** `codeatlas hook` adquiere `IndexLock` (`flock` no bloqueante) por workspace para evitar carreras con indexados en segundo plano, procesa todos los `workspacePaths` (reconociendo también subcarpetas dentro de repos Git), refresca `graph.db` (o delega a `codeatlas index --root ...` en segundo plano si el repo es frío y supera 600 archivos) e inyecta un aviso compacto vía `injectSteps` con `project_root`, tier y notas `[STALE]`. En carpetas no-código devuelve `{}`.
2. **Edición de archivos (`PostToolUse`):** usa `IndexLock` no bloqueante (retorna `{}` en <20 ms si ya hay un indexado activo) y refresca silenciosamente (`{}`) al ejecutarse herramientas de escritura/edición en Antigravity CLI e IDE (`write_file`, `edit_file`, `write_to_file`, `replace_file_content`, `multi_replace_file_content`), difiriendo la analítica global en repos Tier 2 para ediciones pequeñas (`< 25` archivos).
3. **Consultas MCP (`RepoSessionCache`):** crea `DirWatcher` (`inotify`) *antes* de indexar con límite dinámico `2,048–8,192` dirs según `/proc/sys/fs/inotify/max_user_watches`, preserva `cached_overview` y `transient_graph` en no-ops sin cambios (y aplica *debounce* de 2 s al escaneo fallback si `watcher_exceeded`), invalida explícitamente en `annotate_cached` (evitando la limitación de `PRAGMA data_version` en la misma conexión SQLite) y monitorea `config.toml` en `annotations_fingerprint`.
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

- **Versión:** `0.1.0` (binario release con endurecimiento para repos masivos instalado atómicamente en `~/.local/bin/codeatlas` y plugin Antigravity actualizado vía `codeatlas setup antigravity`).
- **Ramas:** cambios de `dogfooding_massive_repos_updates` integrados en `main` mediante fast-forward (worktree conservado).
- **Verificación:** `cargo test --workspace` (**63/63 tests en verde**, 0 warnings), dogfooding verificado en 4 repositorios masivos reales (`microsoft/vscode`, `godotengine/godot`, `kubernetes/kubernetes`, `rust-lang/rust` — hasta 41,833 archivos / 303k nodos), `codeatlas doctor` en `[OK]` completo y notas de dominio activas (6 activas / 0 stale) en `~/.local/share/codeatlas/`.

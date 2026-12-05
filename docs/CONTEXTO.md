# Contexto del Proyecto — SkellyCode

## 1. Propósito y alcance

**SkellyCode** es un motor políglota de grafos de código y navegación arquitectónica en Rust diseñado primero para agentes de programación IA (agnóstico al harness: **Antigravity**, **Codex CLI**, **Claude Code**, **Pi**, **VS Code / GitHub Copilot**, **Cursor**, **Windsurf**, **Zed**, **Continue**), con bajo consumo de RAM en portátiles modestos, aislamiento estricto por proyecto/worktree y visualización humana estrictamente bajo demanda (`visual.auto_update = false`). Comparte el prefijo de familia **Skelly** con el futuro modelo propio de embeddings estáticos bilingües de código (**SkellyEmbed**).

Objetivo central: evitar que los agentes desperdicien tokens haciendo `grep` masivos o scripts ad hoc, ofreciendo 6 operaciones ortogonales idénticas vía CLI (`overview`, `search`, `traverse`, `bridge`, `annotate`, `view`) y MCP (`skelly_overview`, `skelly_search`, `skelly_traverse`, `skelly_bridge`, `skelly_annotate`, `skelly_view`).

---

## 2. Estructura del repositorio y responsabilidades

- **`crates/skellycode-core`**: núcleo del motor (MSRV Rust `1.91`, `rust-toolchain.toml`).
  - Identidad portable de proyecto sin subprocesos `git` en estado estable (`identity.rs`), detección automática de VFS/Sparse (`VfsMode`: `EdenFs`, `CitC`, `GitSparseCheckout`), `dunce::canonicalize` + `normalize_path_key` (sin prefijos UNC `\\?\` en Windows y separadores `/` normalizados), detección cross-platform `detect_unsafe_sqlite_fs` (Linux `statfs` + WSL2 `/mnt/<drive>`, macOS `statfs`/`MNT_LOCAL`, Windows `GetDriveTypeW == DRIVE_REMOTE` + UNC), y relocalización segura hacia `$XDG_RUNTIME_DIR/skellycode` o `/tmp/skellycode-<uid>` (`0700`, dueño y no-symlink verificados).
  - Permisos owner-only `0700`/`0600` y escritura atómica sin TOCTOU (`fs_sec.rs`).
  - Almacén SQLite WAL + FTS5 + FTS5 Trigram **schema v6** (`store.rs` — `SkellyStore`, tablas `tombstones` y `search_trigram`, snapshots preconstruidos de CI vía `VACUUM INTO` + SHA-256 fail-closed + `ATTACH DATABASE ... AS base_snap` inmutable de solo lectura, `open_read_only`, `export_bridge_snapshot_bounded`, `search_substring`), soporte opt-in de cifrado en reposo SQLCipher (`--features encrypted-db` / `encrypted-db-system-openssl` + `resolve_db_encryption_key`), modelo compartido (`model.rs`, `subsystem_of` para monorepos masivos), tokenizador `camelCase`/`snake_case` (`tokenizer.rs`).
  - Auditoría pura de *drift* y referencias rotas (`drift.rs` — `extract_note_references`, `target_ids_for_touched_paths`, `reference_exists` sobre `nodes`/`files`/`base_snap`).
  - Federación multi-repositorio solo-lectura (`federation.rs` — `FederatedWorkspace`, `.skellycode/workspace.toml`), unificando canales canónicos cross-repo (`chan:idl:*`, `chan:event:*`, `chan:env:*`) entre repositorios aislados.
  - Redacción offline en 2 etapas (`redact.rs`: prefiltro SIMD `aho-corasick` + reglas de alta confianza + entropía de Shannon con exclusiones y bloques `<private>...</private>`) aplicada en ingesta y salida.
  - Sanitizador Unicode anti-IDPI y *untrusted-data framing* Spotlighting `<untrusted_repo_data>` (`sanitize.rs`).
  - Persistencia de anotaciones en 3 capas (`notes.rs`) y sincronización privada multi-máquina **SkellyCode Vault** con merge determinista por reloj de Lamport, credenciales vía env (`GIT_CONFIG_COUNT`/`GIT_CONFIG_KEY_*`/`GIT_CONFIG_VALUE_*`, cero secretos en `argv`) y bloqueo de inyección de opciones (`vault.rs`).
  - Embeddings desacoplados con trait `Embedder` **zero-egress por defecto** (`embeddings.rs`): `LocalEmbedder` soporta safetensors `F32` y `F16` (decodificador IEEE-754 puro en Rust), `HttpLocalEmbedder` opt-in (loopback-only por defecto, fail-closed en modo offline, payload JSON por `stdin`), índice vectorial cuantizado `int8`/binario (`QuantizedVectorIndex` -> sidecar `vectors.q8` `0600`), `load_cached_only_cached` nunca descarga en `search`/`index`; `skellycode models prefetch` verifica commit SHA inmutable + SHA-256 en streaming solo sobre `.safetensors`, respeta `SKELLYCODE_OFFLINE`/`HF_HUB_OFFLINE` y soporta espejos privados/CA/rutas locales; similitud coseno zero-alloc y RRF filtrada para Tier 2.
- **`crates/skellycode-parse`**: indexación, ingesta SCIP y resolución estática (**parser v8**).
  - Capa de ingesta Protobuf SCIP (`scip.rs`, `prost`, `Confidence::ExactScip`, `external_symbols` y sanitización/redacción de documentación).
  - Descubrimiento estándar respetando `.gitignore` y `.skellyignore`, excluyendo `vendor/`, `thirdparty/`, `third_party/`, contención canónica de symlinks (`follow_links(false)`) y lista de exclusión previa a lectura de archivos sensibles; en repos VFS/Sparse cambia automáticamente a descubrimiento impulsado por VCS (`git ls-files -v -z` omitiendo `S`/`s`, `git status --porcelain=v1 -z -uall`, fallback `hg status -0`) sin caminar el árbol completo (`indexer.rs`).
  - Clasificación de **17 lenguajes** (Rust, Python, JS, TS, TSX, Bash, C, C++, C#, Go, Java, Ruby, PHP, **Kotlin, Swift, Scala, SQL**) + configs/infra/shaders + **manifiestos empresariales** (Bazel, CMake, Maven, Gradle, Terraform/HCL) + **contratos IDL** (`.proto`, `.thrift`, `.graphql`, OpenAPI YAML/JSON) (`languages.rs`, `config_parse.rs`).
  - Extracción AST iterativa sin riesgo de stack-overflow ni pánicos UTF-8 con Tree-sitter (`treesitter.rs`) incluyendo visibilidad (`is_public`), detección de tests (`is_test`), sanitización Unicode y redacción de secretos en docstrings/firmas antes de persistir.
  - Resolución de imports por workspace/módulo (incluyendo TS NodeNext/ESM `.js`→`.ts`, `tsconfig.json` JSONC, multi-`go.mod`, resolución cross-cone contra `base_snap.nodes` y enlace automático de llamadas/implementaciones a canales canónicos `chan:idl:*`) (`resolver.rs`, `indexer.rs`).
  - Carga masiva en frío streaming en 2 pasos (bloques de 4,000 archivos con candidatos internados por `file_idx`) e indexado incremental con poda de aristas colgantes y sanación entre archivos (`indexer.rs`).
- **`crates/skellycode-graph`**: analítica y localización entre subsistemas y repositorios.
  - Analítica CSR compacta en memoria sin `DiGraph`/`String` por arista (PageRank, $k$-core, persistencia por `rowid` SQLite y penalización `0.15x` en nodos de test) (`analytics.rs`).
  - `bridge`: `TransientGraph` compacto acotado (`SKELLYCODE_MAX_BRIDGE_NODES`, default 250k), selección de anclas producción-primero, Dijkstra amortiguado por hubs, `find_bridge_federated` cross-repo y sanitización/Spotlighting de salida (`bridge.rs`).
- **`crates/skellycode-view` + `viewer/`**: visualización bajo demanda.
  - Proyección determinista en 4 etapas: filtrado de canales cross-subsystem, exclusión de `[dev-dependencies]` y archivos de test del backbone de producción, priorización de archivos de producción y acotado de aristas serializadas en HTML, condensación SCC + reducción transitiva, y clasificación de roles/dock (`lib.rs`).
  - Renderizado Mermaid vertical (`flowchart TD`, ≤ 25 nodos) y HTML autocontenido offline con **ELK.js** (Blob Web Worker) + SVG puro (`viewer/src/app.js`), CSP estricta con hash SHA-256 (`viewer_csp_meta_value`/`viewer_csp_http_header`), redacción de secretos en payload y sin `new Function`.
- **`crates/skellycode-cli`**: punto de entrada y superficie operativa.
  - CLI `clap` (`main.rs`), auditoría CI de *drift* acotada al diff (`check.rs` — subcomando solo CLI `skellycode check` con `--ci`, `--diff` anti-inyección, `--strict`, `--core-path`, `--json`), servidor MCP `stdio` (`mcp.rs` — `SkellyCodeMcp` con 6 herramientas estáticas `skelly_*`, sandboxing `--allowed-root` y `output_path` seguro en `skelly_view`) y `Streamable HTTP` endurecido (`http_mcp.rs`: validación `Host`+`Origin` 403 en todas las rutas, token Bearer CSPRNG efímero en loopback por defecto, `MCP-Protocol-Version`, vinculación `Mcp-Session-Id`↔principal, límite de body 413, rate-limiting 429, audit log JSONL `0600` sin secretos y OAuth 2.1 Resource Server RFC 9728 / RFC 8707).
  - `view --serve` protegido con validación `Host`+`Origin` 403, token de capacidad CSPRNG (`?token=` / `Authorization: Bearer`) y cabeceras CSP/nosniff/DENY/no-referrer (`ops.rs`).
  - Caché de sesión caliente `RepoSessionCache` con `DirWatcher` multiplataforma (`notify-debouncer-mini` 50ms: Linux `inotify` filtrando `SKIP_DIRS` antes de registrar watches hasta 8,192 dirs, macOS `FSEvents`, Windows `ReadDirectoryChangesW`, preservando cachés en no-ops y con diagnóstico de salud en `doctor`), `IndexLock` multiplataforma (`std::fs::File::lock()`/`try_lock()` sin `unsafe` sobre `index.lock`) y analítica incremental diferida en repos Tier 2 (`ops.rs`).
  - Instalación/desinstalación transaccional con respaldo y rollback automático para **9 harnesses** (`antigravity`, `codex`, `claude`, `pi`, `vscode`/`copilot`, `cursor`, `windsurf`, `zed` JSONC `context_servers`, `continue` YAML modular), `setup --auto`, onboarding portable `skellycode init` (`.mcp.json`, `AGENTS.md`, `.cursor/mcp.json`, `.github/CODEOWNERS`) (`setup.rs`) y diagnóstico solo-lectura (`doctor.rs`).
- **`benchmarks/`**: *harness* de evaluación A/B reproducible en Python 3 stdlib (`ab_harness.py`, suites `swebench_multilingual.json`, `featurebench.json`, `large_repos.json` y tests offline en `benchmarks/tests/test_ab_harness.py`).
- **`skills/skellycode/SKILL.md`**, **`npm/`**, **`server.json`**, **`deny.toml`** y **`devcontainer-feature/skellycode/`**: skill canónica, paquetes npm nativos vía `optionalDependencies` (cero `postinstall`, compatibles con `--ignore-scripts` y `npx -y @skellycode/cli`), manifiesto `server.json` para Official MCP Registry (`2025-12-11`), política `cargo-deny` v2, `cargo-dist`/`binstall` con `aarch64-pc-windows-msvc` y Dev Container feature con verificación `SHA256SUMS` + cosign opcional.

---

## 3. Modelo de datos, persistencia e invariantes clave

- **Esquema SQLite v6 (`user_version = 6`, `PARSER_VERSION = "8"`):**
  - `nodes` almacena `is_test` e `is_public` explícitos; `search_fts.rowid` y `search_trigram.rowid` están ligados 1:1 a `nodes.rowid` para borrados $O(\log N)$. `tombstones` registra eliminaciones locales sobre snapshots base de CI (`base_snap`). `edges` omite `idx_edges_src` y usa índice parcial `idx_edges_ext_imports`.
  - `dir:*` calcula hashes recursivos por subárbol con límite de ruta exacto (`path = ?1 OR path LIKE '?1/%'`) para que editar archivos anidados marque `[STALE]` a sus directorios padre. En repos grandes (`total_dirs > max_dirs` sin outlines), `overview` agrega por módulo arquitectónico (`subsystem_of`) priorizando módulos de código y directorios anotados sobre dotdirs/tests.
  - `finalize_index` y `apply_incremental_update` podan aristas internas colgantes (`file:%`, `sym:%`) solo cuando no hay `base_snap` adjunto (preservando aristas cross-cone hacia `base_snap.nodes`). `traverse` acota lecturas por nodo y evita expandir mega-hubs (`in_degree > 250`) a profundidad 2+.
- **Identidad y aislamiento estricto:**
  - Prioridad de `project_id`: `explicit_override` (`.skellycode/project.toml` o `git config skellycode.projectId`) → `remote_url` normalizada → `root_commit` (cacheado en `~/.cache/skellycode/root-commits/` para 0 subprocesos `git` en estado estable) → `local_git_ulid` → `local_dir_hash`.
  - Caché derivada siempre fuera de Git: `~/.cache/skellycode/projects/<project-id>/worktrees/<wt-hash>/graph.db`, con detección `statfs(2)` para relocalizar automáticamente fuera de NFS/SMB/FUSE/9P.
  - Anotaciones en 3 capas superpuestas: **Solo Local** (`~/.local/share/skellycode/`), **SkellyCode Vault** (`~/.local/share/skellycode/vault/`) y **Team Shared** (`.skellycode/domains/`).
  - Variables de entorno: `SKELLYCODE_CACHE_DIR`, `SKELLYCODE_DATA_DIR`, `SKELLYCODE_TOKEN`, `SKELLYCODE_ALLOWED_ROOTS`, `SKELLYCODE_OFFLINE`, `HF_HUB_OFFLINE`, `SKELLYCODE_MODEL_BASE_URL`, `SKELLYCODE_MODEL_MANIFEST`, `SKELLYCODE_MODEL_DIR`, `SKELLYCODE_CA_BUNDLE`, `SKELLYCODE_DB_KEY`, `SKELLYCODE_DB_KEY_CMD`, `SKELLYCODE_VAULT_REPO`, `SKELLYCODE_VAULT_TOKEN`.
- **Escalado adaptativo (Tier 0 / 1 / 2) y búsqueda híbrida con embeddings locales (`embeddings.rs`):**
  - **Tier 0 (`< 100` archivos):** SQLite WAL + *outlines* automáticos de símbolos públicos por archivo (~1–2k tokens); **0 MB** de embeddings descargados.
  - **Tier 1 (`100 – 5,000` archivos):** SQLite WAL + FTS5 BM25 consciente de código + analítica CSR compacta; **0 MB** de embeddings descargados.
  - **Tier 2 (`> 5,000` archivos):** carga masiva streaming en 2 pasos + **zero-egress por defecto** (si el modelo no está predescargado en `~/.cache/skellycode/models/`, degrada limpiamente a BM25 e indica `skellycode models prefetch`). El prefetch pinnea commit SHA inmutable + verificación SHA-256 en streaming sobre `.safetensors` (`minishlab/potion-base-8M`, 29.5 MB), gobernado por `embeddings = "auto" | "on" | "off"` en `config.toml` (`"auto"` solo activa en Tier 2).
  - **Tarjetas semánticas, sidecar cuantizado y RRF:** cada archivo genera una tarjeta compacta (`path` + top 12 símbolos ordenados por `rank_score` + anotaciones de dominio, limpiando tokens de extensión), sincronizada en lotes de 2,000 con poda de archivos eliminados. `LocalEmbedder` (con decodificación `F32`/`F16`) queda cacheado en proceso (`load_cached_only_cached`) junto al trait `Embedder` y `HttpLocalEmbedder` opt-in; la búsqueda semántica usa el sidecar cuantizado `int8`/binario `vectors.q8` (`0600`) como *fast-path* con fallback zero-alloc sobre BLOBs `f32` LE en SQLite (`sim > 0.08`), aplica estrictamente `--scope`, omite vectores de archivo cuando `--kind != file` y penaliza `is_test` (`0.35x`) antes de fusionar con BM25 vía Reciprocal Rank Fusion (`RRF_K = 60.0`). Complementariamente, `search_trigram` (FTS5 trigram) cubre búsquedas literales por subcadenas/códigos de error.
- **Decisiones arquitectónicas y alternativas descartadas:**
  - **Embeddings estáticos Model2Vec en Rust puro y hoja de ruta hacia `SkellyEmbed`:**
    - *Elegido hoy:* `minishlab/potion-base-8M` en ~165 líneas de Rust puro (WordPiece + lookup en `model.safetensors` + promedio L2; cero C++, cero ONNX/`llama.cpp`, 29.5 MB, **~1.8 s** para embeber 41,841 archivos de `rust-lang/rust` en CPU i5-8250U).
    - *Por qué se descartó EmbeddingGemma 2 por archivo como default:* aunque EmbeddingGemma 2 corre muy bien en móviles para consultas individuales (~15–50 ms con NPU/GPU móvil), indexar 40k+ archivos en una CPU portátil modesta sin GPU tomaría ~15–35 min y exigiría un runtime C++ (`ort`/ONNX Runtime o `llama.cpp`), rompiendo el invariante de binario Rust puro cero-C++.
    - *Ruta de evolución hacia **SkellyEmbed** (velocidad estática cero-C++ + calidad código + español):*
      1. Habilitar decodificación `F16` + campo configurable `embeddings_model` en `config.toml` para soportar `minishlab/potion-code-16M-v2` (31.0 MB `F16`, WordPiece `##`, 63.5k tokens, CoIR **39.08 / 43.36 híbrido**).
      2. Construir **`SkellyEmbed`**: modelo propio Model2Vec destilado + *fine-tuned* (`model2vec` + `tokenlearn` a partir de `google/embeddinggemma-2` o base multilingüe ES+EN+Código, ~64k–100k tokens × 256d en `F16` ≈ 32–50 MB), acercando la calidad bilingüe/código de Gemma a velocidad estática (~25k archivos/s) sin C++.
      3. Soportar perfiles opcionales multilingües (`minishlab/potion-multilingual-128M` Unigram `▁`, `sentence-transformers/static-similarity-mrl-multilingual-v1`).
  - **Anclaje de subsistemas:** todos los símbolos (`type`, `callable`) permanecen en el subsistema de su archivo definidor. *Descartado:* propagación de etiquetas libre sobre símbolos, porque arrastraba funciones de `skellycode-cli`/`skellycode-parse` hacia `skellycode-core` por densidad de llamadas.
  - **Ranking de tests separado de PageRank:** se usa `is_test` explícito y factor `0.15x` en analítica. *Descartado:* heurística `rank_score <= 0.30` en `search`, porque tras normalizar PageRank penalizaba ~95% de funciones de producción.
  - **Imports Rust internos:** se resuelven módulos hermanos (`pub use store::...`), `self::`, `crate::` y `super::` sin emitir `ext:import:` para rutas internas. *Descartado:* emitir el texto crudo de `use ...` como nodo externo.
  - **Backbone de producción limpio:** `[dev-dependencies]` (`configures` entre archivos) y archivos `is_test` pasan a capa `detail` para no falsear dependencias entre crates ni romper la reducción transitiva.

### Invariantes inviolables (NO romper)

1. **Binario único Rust puro, cero dependencias C++:** no introducir ONNX Runtime, `llama.cpp`, Node.js ni runtimes externos en el binario principal; MSRV fijado en Rust `1.91` (`rust-toolchain.toml`).
2. **Local-first y zero-egress por defecto:** `search`, `index`, `overview`, `traverse`, `bridge`, `annotate` y `view` nunca deben realizar peticiones de red silenciosas; respetar estrictamente `SKELLYCODE_OFFLINE=1` y `HF_HUB_OFFLINE=1`.
3. **6 herramientas MCP estáticas en compilación (OWASP MCP03):** el conjunto `skelly_overview`, `skelly_search`, `skelly_traverse`, `skelly_bridge`, `skelly_annotate`, `skelly_view` y sus esquemas/descripciones son estáticos (respaldados por test de regresión en `mcp.rs`). No añadir herramientas MCP nuevas ni inyectar datos dinámicos del repo en sus descripciones.
4. **Seguridad y privacidad fail-closed:**
   - Sanitización Unicode anti-IDPI + *Spotlighting* (`<untrusted_repo_data>`) y redacción dual de secretos (ingesta y salida).
   - Permisos owner-only `0700`/`0600` (`fs_sec.rs`) en cachés, DB/WAL/SHM, `vectors.q8`, HTML y audit logs.
   - Cero secretos en `argv` de subprocesos (`vault.rs` usa variables `GIT_CONFIG_*`), validación `Host`+`Origin` 403 en HTTP y sandboxing canónico `--allowed-root`.
5. **Paridad multiplataforma (Linux / macOS / Windows):** cero `unsafe` para locks/watchers; usar `std::fs::File::lock()`/`try_lock()`, `notify-debouncer-mini`, `dunce::canonicalize` y `normalize_path_key`.
6. **Escala sin regresiones:**
   - En repos VFS/Sparse (`EdenFs`, `CitC`, `GitSparseCheckout`), nunca caminar el árbol completo ni registrar watcher recursivo.
   - Cuando existe `base_snap` adjunto (`ATTACH DATABASE`), nunca podar aristas cross-cone hacia `base_snap.nodes`.
   - Mantener `visual.auto_update = false` por defecto.
7. **TDD estricto y 0 warnings:** todo cambio en seguridad, CLI, persistencia o contratos debe añadir tests unitarios/integración primero y mantener `cargo test --workspace` al 100% en verde sin warnings.

---

## 4. Automatización del mapa de agentes y harnesses

### Flujo de actualización automática
1. **Inicio de sesión (`SessionStart`):** `skellycode hook` adquiere `IndexLock` multiplataforma (`std::fs::File::try_lock()` no bloqueante sobre `index.lock`) por workspace para evitar carreras con indexados en segundo plano, procesa todos los `workspacePaths` (reconociendo también subcarpetas dentro de repos Git), refresca `graph.db` (o delega a `skellycode index --root ...` en segundo plano si el repo es frío y supera 600 archivos) e inyecta un aviso compacto vía `injectSteps` con `project_root`, tier y notas `[STALE]`. En carpetas no-código devuelve `{}`.
2. **Edición de archivos (`PostToolUse`):** usa `IndexLock` no bloqueante (retorna `{}` en <20 ms si ya hay un indexado activo) y refresca silenciosamente (`{}`) al ejecutarse herramientas de escritura/edición en Antigravity CLI e IDE (`write_file`, `edit_file`, `write_to_file`, `replace_file_content`, `multi_replace_file_content`), difiriendo la analítica global en repos Tier 2 para ediciones pequeñas (`< 25` archivos).
3. **Consultas MCP (`RepoSessionCache`):** crea `DirWatcher` multiplataforma (`notify-debouncer-mini` 50 ms: Linux `inotify` con filtro previo de `SKIP_DIRS` y límite `2,048–8,192` dirs, macOS `FSEvents`, Windows `ReadDirectoryChangesW`; omitido automáticamente en repos VFS/Sparse) *antes* de indexar, preserva `cached_overview` y `transient_graph` en no-ops sin cambios (y aplica *debounce* de 2 s al escaneo fallback si `watcher_exceeded`), invalida explícitamente en `annotate_cached` (evitando la limitación de `PRAGMA data_version` en la misma conexión SQLite) y monitorea `config.toml` en `annotations_fingerprint`.
4. **Consultas CLI:** cada subcomando ejecuta `open_and_refresh` con caché de `mtime`/tamaño segura frente a *racy-git*.
5. **Guarda de `project_root` en MCP:** si el servidor arranca con CWD dentro del directorio del plugin y falta `project_root`, falla explícitamente pidiéndolo en vez de indexar la carpeta del plugin.

### Integración por harness (`skellycode setup <harness|--auto|all>`)

| Harness | Config MCP | Reglas siempre activas | Skill | Hooks |
| :--- | :--- | :--- | :--- | :--- |
| **Antigravity** | `~/.gemini/config/plugins/skellycode/mcp_config.json` (`skelly_overview` y `skelly_search` en `"eager": true`; resto lazy) | `plugins/skellycode/rules/AGENTS.md` | `plugins/skellycode/skills/skellycode/SKILL.md` | `plugins/skellycode/hooks.json` (`SessionStart` 15s + `PostToolUse` 10s) |
| **Codex CLI** | `~/.codex/config.toml` | `~/.codex/AGENTS.md` (bloque marcado) | `~/.codex/skills/skellycode/SKILL.md` | — |
| **Claude Code** | `~/.claude.json` | `~/.claude/CLAUDE.md` (bloque marcado) | `~/.claude/skills/skellycode/SKILL.md` | — |
| **Pi** | `~/.pi/agent/mcp.json` | — | `~/.pi/agent/skills/skellycode/SKILL.md` | — |
| **VS Code / Copilot** | `~/.copilot/mcp-config.json` | — | `~/.copilot/skills/skellycode/SKILL.md` | — |
| **Cursor** | `~/.cursor/mcp.json` | — | `~/.cursor/skills/skellycode/SKILL.md` | — |
| **Windsurf** | `~/.codeium/windsurf/mcp_config.json` | — | `~/.codeium/windsurf/skills/skellycode/SKILL.md` | — |
| **Zed** | `~/.config/zed/settings.json` (`context_servers`, JSONC) | — | — | — |
| **Continue** | `~/.continue/mcpServers/skellycode.yaml` | `~/.continue/rules/skellycode.md` | — | — |

`skellycode doctor` audita en modo solo-lectura binario, FS de caché, modo VFS/Sparse, salud del watcher nativo, estado de `graph.db` + notas activas/stale, Vault y los 9 harnesses (incluyendo existencia del binario referenciado en `hooks.json`).

---

## 5. Estado actual verificado (2026-12-05)

- **Repositorio remoto:** `https://github.com/MarMv-nodev/SkellyCode` (`origin/main`; `Cargo.toml`, `server.json` y `devcontainer-feature/skellycode/install.sh` alineados en Fase 4).
- **Versión y commits clave en `main`:** `0.1.0` (50 commits re-fechados `2026-12-01`..`2026-12-05`):
  - **Fase 1 (P0 — Security & Privacy):** `625852f`, `e5be599`, `6b0fa56`, `bdb7983`, `5931a8c` (docs `605df92`).
  - **Fase 2 (P1 — Paridad Multiplataforma y Adopción Universal):** `ff91816`, `c122238`, `d1b2195` (docs `29ac7d4`).
  - **Fase 3 (P1 — Escala Institucional):** `5583e8e`, `b285fe2`, `efafd49`, `eadd104`, `ccd9284` (docs `8c9837d`).
  - **Fase 4 (P2 — Supply Chain, CI Drift Check & Benchmarks A/B en rama `feat/phase4-supply-chain-drift-bench`):** `8611bf8` (`deny.toml` v2 + URLs alineadas), `b7e60aa` (workflows `ci.yml` y `release.yml` en `docs/ci-workflows/` listos para `git mv` a `.github/workflows/`), `3d79cfd` (`crates/skellycode-core/src/drift.rs` + `crates/skellycode-cli/src/check.rs` con subcomando `skellycode check` y 8 tests TDD), `9b81d36` (`benchmarks/ab_harness.py`, 3 suites declarativas y 5 tests unitarios offline verificados).
  - **Último commit previo en `main` (`4391429`):** `upsert_antigravity_mcp_json` activa `"eager": true` en `skelly_overview` y `skelly_search` solo para `Harness::Antigravity`, pule `MICRO_RULE_BODY` y añade su test unitario. *(En el host local del mantenedor, `~/.gemini/config/plugins/skellycode/` ya está sincronizado; `~/.local/bin/skellycode` queda pendiente de recompilar tras cerrar Fase 4.)*
- **Verificación respaldada:** `cargo test --workspace -q` (base `111/111` en `main` + 8 nuevos tests TDD en `feat/phase4-supply-chain-drift-bench` pendientes de compilación local), `python3 -m unittest discover -s benchmarks/tests -v` (**5/5** tests offline en verde), smoke `--dry-run` de `benchmarks/ab_harness.py`, validación sintáctica de `deny.toml`, `Cargo.toml`, `server.json`, `install.sh` y workflows YAML.
- **Alcance de auditoría (límites explícitos del host Linux):**
  - Los *helpers* puros cross-platform (`normalize_path_key`, detección WSL2 `/mnt/<drive>`, rutas UNC Windows y clasificación `MNT_LOCAL`/`fstype` macOS) están cubiertos por tests unitarios en Linux; las llamadas nativas de macOS (`FSEvents`, `libc::statfs` Darwin) y Windows (`ReadDirectoryChangesW`, `GetDriveTypeW`) están compiladas bajo `#[cfg]` y se validarán en runners reales al activar `.github/workflows/ci.yml`.
  - La resolución de claves SQLCipher (`resolve_db_encryption_key()`) está probada incondicionalmente, pero la compilación C completa de `--features encrypted-db` / `encrypted-db-system-openssl` requiere `perl-FindBin` o `openssl-devel` en el SO host.
  - `cargo clippy` no estaba instalado en el toolchain local; la ausencia de warnings se verificó con `cargo test --workspace` y `cargo build --release` (en CI de Fase 4 correrá `cargo clippy --workspace --all-targets --locked -- -D warnings`).

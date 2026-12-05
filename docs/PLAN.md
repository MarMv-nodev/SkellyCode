# Plan de Trabajo — SkellyCode

## 1. Hitos completados

- [x] **Fase 1 — MVP (`68d6e5e`):** `skellycode-core`, `skellycode-parse`, CLI + MCP `stdio`, `setup`/`restore`/`uninstall` transaccional y `doctor` solo-lectura.
- [x] **Fase 2 — Grafo y políglota (`3fec0a8`):** analítica `petgraph`, `bridge`, 13 lenguajes, canales evento/shader/env e indexado streaming Tier 2.
- [x] **Fase 3 — Visualización bajo demanda (`fca456b`):** visor HTML offline táctil, `--serve`, Mermaid vertical, `view` y `visual.auto_update` opt-in.
- [x] **Fases 4A–4D (`e17a14d`–`f329806`):** SkellyCode Vault (Lamport sync), MCP Streamable HTTP seguro (`Origin` 403 / `Bearer` 401), Model2Vec puro en Rust + RRF, `setup all`, metadatos `cargo-dist`/`binstall`, Dev Container feature y `README.md`.
- [x] **Proyección 4 etapas y visor ELK.js + SVG puro (`08ed37f`, `23d5337`):** condensación SCC + reducción transitiva, dock tipado y reemplazo de Cytoscape por ELK.js Blob Worker + SVG.
- [x] **Refactorización integral (`4f1fccb`–`beea732`):** simplificación de los 5 crates (-54% a -62% LOC en `core`/`parse`/`graph`) manteniendo todos los tests en verde.
- [x] **Rendimiento y precisión políglota (`64aad39`–`2fb91dc`):** carga masiva en frío, `RepoSessionCache` con `inotify`, guarda de CWD del plugin MCP, extracción de componentes TSX y correcciones Go/TS.
- [x] **Fidelidad del mapa y automatización de agentes (`dcf1451`):**
  - Schema v4 (`is_test`, `is_public`), parser v6, anclaje de subsistemas, resolución de imports Rust internos, exclusión de `[dev-dependencies]`/`tests/` del backbone y conteo/hash recursivo de anotaciones.
  - Poda de aristas colgantes y sanación incremental entre archivos; corrección de carrera en `DirWatcher`, `annotate_cached` y `config.toml` en fingerprint.
  - Inyección compacta en `SessionStart`, soporte multi-workspace/subcarpetas Git, offload en frío (>600 archivos), matcher `PostToolUse` CLI+IDE, reglas siempre activas en Antigravity/Codex/Claude y auditoría completa en `doctor`.
- [x] **Dogfooding en repos masivos reales (`2cb6be4`–`512bf21`):**
  - Validado sobre `microsoft/vscode` (19.5k f), `godotengine/godot` (4.6k f tras excluir `thirdparty/`), `kubernetes/kubernetes` (22.5k f tras excluir `vendor/`) y `rust-lang/rust` (41.8k f).
  - Parser v7 (recorrido iterativo, truncado UTF-8 seguro, TS ESM `.js`→`.ts` 9.1%→93.9%, JSONC `tsconfig`, multi-`go.mod` 11.0%→61.5%, exclusión `vendor/`/`thirdparty/`, filtro llamadas producción→test, `subsystem_of` monorepo).
  - Schema v5, carga masiva streaming 2-pasos, analítica CSR compacta + `rowid`, `bridge` compacto producción-primero, búsqueda Tier 2 con filtros estrictos (`0/10` fugas) + embedder cacheado, `overview` arquitectónico en repos masivos, `traverse` acotado, `view` HTML compacto, `IndexLock` (`flock`) para hooks (carrera 30s→18ms) y `RepoSessionCache` cálido (`0.5–0.8 ms` MCP).
- [x] **Rebranding integral a `SkellyCode` (familia `Skelly`):**
  - Renombrado completo de los 5 crates (`skellycode-*`), binario `skellycode`, herramientas MCP (`skelly_*`), env vars (`SKELLYCODE_*`), rutas (`~/.cache/skellycode/`, `~/.local/share/skellycode/`, `.skellycode/`), visor ELK.js/SVG, skill, devcontainer feature y docs vivas.
  - Migración limpia del plugin Antigravity (`skellycode setup antigravity`), binario `~/.local/bin/skellycode` y 6 notas de dominio locales.
- [x] **Fase 1 institucional (P0 — Security-by-Design & Privacy-by-Design):**
  - **Hito 1.1 (`ee95e2f`):** Zero-egress por defecto en `search`/`index`, `SKELLYCODE_OFFLINE`/`HF_HUB_OFFLINE`, pinneado de modelos por commit SHA inmutable + SHA-256 en streaming solo `.safetensors`, espejos/CA/rutas locales en `models prefetch` y verificación `SHA256SUMS` + cosign opcional en `devcontainer-feature/skellycode/install.sh`.
  - **Hito 1.2 (`3c1d652`):** `--allowed-root` / `SKELLYCODE_ALLOWED_ROOTS` con contención canónica en MCP, restricción de `output_path` en `skelly_view`, `.skellyignore`, contención de symlinks y denylist previa a lectura para archivos sensibles (`.env`, `.env.*`, claves/certificados, `.netrc`, `.npmrc`, credenciales).
  - **Hito 1.3 (`1b779de`):** sanitizador Unicode anti-IDPI (`sanitize.rs`), *Spotlighting* (`<untrusted_repo_data>`) en salidas/hooks y test de regresión OWASP MCP03 para definiciones estáticas de las 6 herramientas MCP.
  - **Hito 1.4 (`268ae9a`):** redacción dual de secretos en 2 etapas (prefiltro SIMD `aho-corasick` + reglas de alta confianza + entropía de Shannon), permisos `0700`/`0600` (`fs_sec.rs`), fallback NFS/SMB seguro (`$XDG_RUNTIME_DIR/skellycode` o `/tmp/skellycode-<uid>`), soporte opt-in SQLCipher (`encrypted-db` / `encrypted-db-system-openssl`) y hardening de `vault.rs` (cero secretos en `argv`, bloqueo de inyección de opciones).
  - **Hito 1.5 (`3b7f853`):** hardening de Streamable HTTP MCP (`Host`+`Origin` 403 en todas las rutas, token Bearer CSPRNG efímero en loopback, `MCP-Protocol-Version`, vinculación `Mcp-Session-Id`↔principal, límite de body 413, rate-limiting 429, audit log JSONL `0600`, OAuth 2.1 Resource Server RFC 9728 / RFC 8707) y visor offline con CSP SHA-256 estricto, eliminación de `new Function` y token de capacidad en `view --serve`.

- [x] **Fase 2 institucional (P1 — Paridad Multiplataforma Linux/macOS/Windows y Adopción Universal):**
  - **Hito 2.1 (`fee3ece`):** MSRV Rust `1.91` (`rust-toolchain.toml`), `IndexLock` con `std::fs::File::lock()`/`try_lock()` (cero `unsafe`), `DirWatcher` multiplataforma con `notify-debouncer-mini` (Linux `inotify` filtrando `SKIP_DIRS` antes de registrar watches, macOS `FSEvents`, Windows `ReadDirectoryChangesW`) + diagnóstico en `doctor`, `dunce::canonicalize` + `normalize_path_key` en todo el workspace y `detect_unsafe_sqlite_fs` cross-OS (Linux/WSL2/macOS/Windows).
  - **Hito 2.2 (`2b8c7a7`):** cobertura universal de **9 harnesses** en `setup.rs` y `doctor.rs` (añadidos VS Code/Copilot, Cursor, Windsurf, Zed JSONC `context_servers` y Continue YAML modular), `skellycode setup --auto` y `skellycode init` (`.mcp.json` portable, `AGENTS.md`, `.cursor/mcp.json` y `.github/CODEOWNERS` opcionales).
  - **Hito 2.3 (`a8f14f9`):** `aarch64-pc-windows-msvc` en `cargo-dist` y `cargo-binstall`, distribución npm nativa vía `optionalDependencies` sin `postinstall` (`npm/cli`, 6 paquetes plataforma, compatible `--ignore-scripts`) y manifiesto `server.json` para el Official MCP Registry (`2025-12-11`).

- [x] **Fase 3 institucional (P1 — Escala Institucional 200k–10M+ archivos, SCIP, VFS/Sparse, IDL y Multi-Repo):**
  - **Hito 3.1 (`c8e8644`):** capa de ingesta Protobuf SCIP (`skellycode ingest-scip`, `prost`, `Confidence::ExactScip`, `external_symbols`, sanitización/redacción de documentación).
  - **Hito 3.2 (`ab87868`):** Schema v6 (`tombstones` + `search_trigram`), `skellycode snapshot export|import|status` (`VACUUM INTO` + SHA-256 fail-closed), overlay delta local apilado vía `ATTACH DATABASE ... AS base_snap` inmutable y `TransientGraph` acotado (`SKELLYCODE_MAX_BRIDGE_NODES`, default 250k).
  - **Hito 3.3 (`cfbf32c`):** detección automática VFS/Sparse (`EdenFs`, `CitC`, `GitSparseCheckout`), descubrimiento incremental impulsado por VCS (`git ls-files -v -z` omitiendo `S`/`s`, `git status --porcelain=v1 -z -uall`, fallback `hg status -0`), resolución cross-cone contra `base_snap.nodes`, exclusión de watcher recursivo en VFS y diagnóstico en `doctor`.
  - **Hito 3.4 (`a668381`):** 4 lenguajes empresariales (**Kotlin, Swift, Scala, SQL**, parser v8), 5 manifiestos/build-graphs (**Bazel, CMake, Maven, Gradle, Terraform/HCL**), nodos puente IDL de primera clase (`.proto`, `.thrift`, `.graphql`, OpenAPI YAML/JSON -> `chan:idl:*` con enlace automático a código) y federación multi-repo (`FederatedWorkspace`, `find_bridge_federated`, `--workspace` en `search`/`traverse`/`bridge`).
  - **Hito 3.5 (`1c40191`):** trait `Embedder` desacoplado, soporte `F16` en safetensors, `HttpLocalEmbedder` opt-in con guardas loopback/offline, índice vectorial cuantizado `int8`/binario (`vectors.q8` `0600`) y búsqueda literal por subcadenas FTS5 trigram (`search_substring` integrada en `search`).

---

## 2. Backlog técnico (Plan institucional Fase 4 y `SkellyEmbed`)

- [ ] **Fase 4 (P2) — Supply Chain, Gobernanza de Equipos y Benchmarks A/B:**
  1. CI reproducible (SBOM CycloneDX/SPDX, SLSA/Cosign, `cargo-deny`/`cargo-audit`), `skellycode check` en CI (drift de notas/fronteras) y harness A/B de reducción de tokens.
- [ ] **Evolución de embeddings Tier 2 y desarrollo de `SkellyEmbed` (calidad código + español manteniendo velocidad Model2Vec cero-C++):**
  1. Añadir campo configurable `embeddings_model` en `config.toml` aprovechando el decodificador `F16` ya implementado para habilitar `minishlab/potion-code-16M-v2` (31 MB, CoIR 43.36 híbrido).
  2. Diseñar, destilar y entrenar **`SkellyEmbed`** (`model2vec` + `tokenlearn` a partir de `google/embeddinggemma-2` o base multilingüe ES+EN+Código en ~32–50 MB `F16`) con soporte opcional Unigram, validado con benchmark bilingüe español ↔ código en hardware objetivo.

---

## 3. Criterios de verificación y mantenimiento

- **Tests:** ejecutar `cargo test --workspace` (111 tests) con 0 warnings; aplicar TDD estricto en seguridad, bugs, parsers, resolución y persistencia.
- **Verificación aislada:** probar el binario release con `SKELLYCODE_CACHE_DIR` y `SKELLYCODE_DATA_DIR` temporales antes de modificar rutas en `~`, limpiando temporales al terminar.
- **Docs vivas:** mantener sincronizados `README.md`, `docs/CONTEXTO.md` y `docs/PLAN.md` tras cada hito o decisión arquitectónica relevante.

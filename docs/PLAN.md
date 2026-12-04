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

---

## 2. Backlog técnico

- [ ] **Evolución de embeddings Tier 2 y desarrollo de `SkellyEmbed` (calidad código + español manteniendo velocidad Model2Vec cero-C++):**
  1. Añadir decodificación `F16` + campo configurable `embeddings_model` en `config.toml` para habilitar `minishlab/potion-code-16M-v2` (31 MB, CoIR 43.36 híbrido).
  2. Diseñar, destilar y entrenar **`SkellyEmbed`** (`model2vec` + `tokenlearn` a partir de `google/embeddinggemma-2` o base multilingüe ES+EN+Código en ~32–50 MB `F16`) con soporte opcional Unigram, validado con benchmark bilingüe español ↔ código en hardware objetivo.
- [ ] Evaluar wiring de hooks nativos en `Claude Code` (`~/.claude/settings.json`) y confirmar ruta estándar de reglas globales en `Pi`.
- [ ] Limpieza opcional de worktrees históricos (`agent_map_automation_check`, `dogfooding_massive_repos_updates`) y renombrado de carpeta local `~/Dev/Codebase Map` → `~/Dev/SkellyCode`.
- [ ] Preparar publicación de release `v0.1.0` con binarios precompilados vía `cargo-dist`.

---

## 3. Criterios de verificación y mantenimiento

- **Tests:** ejecutar `cargo test --workspace` (63 tests) con 0 warnings; aplicar TDD estricto en bugs, parsers, resolución y persistencia.
- **Verificación aislada:** probar el binario release con `SKELLYCODE_CACHE_DIR` y `SKELLYCODE_DATA_DIR` temporales antes de modificar rutas en `~`, limpiando temporales al terminar.
- **Docs vivas:** mantener sincronizados `README.md`, `docs/CONTEXTO.md` y `docs/PLAN.md` tras cada hito o decisión arquitectónica relevante.

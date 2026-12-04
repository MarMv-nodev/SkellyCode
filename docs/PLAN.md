# Plan de Trabajo — CodeAtlas

## 1. Hitos completados

- [x] **Fase 1 — MVP (`68d6e5e`):** `codeatlas-core`, `codeatlas-parse`, CLI + MCP `stdio`, `setup`/`restore`/`uninstall` transaccional y `doctor` solo-lectura.
- [x] **Fase 2 — Grafo y políglota (`3fec0a8`):** analítica `petgraph`, `map_bridge`, 13 lenguajes, canales evento/shader/env e indexado streaming Tier 2.
- [x] **Fase 3 — Visualización bajo demanda (`fca456b`):** visor HTML offline táctil, `--serve`, Mermaid vertical, `map_view` y `visual.auto_update` opt-in.
- [x] **Fases 4A–4D (`e17a14d`–`f329806`):** CodeAtlas Vault (Lamport sync), MCP Streamable HTTP seguro (`Origin` 403 / `Bearer` 401), Model2Vec puro en Rust + RRF, `setup all`, metadatos `cargo-dist`/`binstall`, Dev Container feature y `README.md`.
- [x] **Proyección 4 etapas y visor ELK.js + SVG puro (`08ed37f`, `23d5337`):** condensación SCC + reducción transitiva, dock tipado y reemplazo de Cytoscape por ELK.js Blob Worker + SVG.
- [x] **Refactorización integral (`4f1fccb`–`beea732`):** simplificación de los 5 crates (-54% a -62% LOC en `core`/`parse`/`graph`) manteniendo todos los tests en verde.
- [x] **Rendimiento y precisión políglota (`64aad39`–`2fb91dc`):** carga masiva en frío, `RepoSessionCache` con `inotify`, guarda de CWD del plugin MCP, extracción de componentes TSX y correcciones Go/TS.
- [x] **Fidelidad del mapa y automatización de agentes (`dcf1451`, rama `agent_map_automation_check`):**
  - Schema v4 (`is_test`, `is_public`), parser v6, anclaje de subsistemas, resolución de imports Rust internos, exclusión de `[dev-dependencies]`/`tests/` del backbone y conteo/hash recursivo de anotaciones.
  - Poda de aristas colgantes y sanación incremental entre archivos; corrección de carrera en `DirWatcher`, `annotate_cached` y `config.toml` en fingerprint.
  - Inyección compacta en `SessionStart`, soporte multi-workspace/subcarpetas Git, offload en frío (>600 archivos), matcher `PostToolUse` CLI+IDE, reglas siempre activas en Antigravity/Codex/Claude y auditoría completa en `doctor`.
- [x] **Documentación viva al día:** actualización de `README.md` y creación de `docs/CONTEXTO.md` y `docs/PLAN.md`.
- [x] **Dogfooding en repos masivos reales (`2cb6be4`–`c1b8521`, rama `dogfooding_massive_repos_updates`):**
  - Validado sobre `microsoft/vscode` (19.5k f), `godotengine/godot` (4.6k f tras excluir `thirdparty/`), `kubernetes/kubernetes` (22.5k f tras excluir `vendor/`) y `rust-lang/rust` (41.8k f).
  - Parser v7 (recorrido iterativo, truncado UTF-8 seguro, TS ESM `.js`→`.ts` 9.1%→93.9%, JSONC `tsconfig`, multi-`go.mod` 11.0%→61.5%, exclusión `vendor/`/`thirdparty/`, filtro llamadas producción→test, `subsystem_of` monorepo).
  - Schema v5, carga masiva streaming 2-pasos, analítica CSR compacta + `rowid`, `bridge` compacto producción-primero, búsqueda Tier 2 con filtros estrictos (`0/10` fugas) + embedder cacheado, `overview` arquitectónico en repos masivos, `traverse` acotado, `view` HTML compacto, `IndexLock` (`flock`) para hooks (carrera 30s→18ms) y `RepoSessionCache` cálido (`0.5–0.8 ms` MCP).

---

## 2. Despliegue y cierre

- [x] **Instalar binario `v0.1` inicial y dogfooding de anotaciones:** completado en `main` (`50f40dd`).
- [x] **Integrar `dogfooding_massive_repos_updates` en `main` y reinstalar `~/.local/bin/codeatlas`:** fusionado por fast-forward a `main`, binario instalado atómicamente en `~/.local/bin/codeatlas` y plugin Antigravity refrescado (`63/63 tests`, `codeatlas doctor` `[OK]`).

---

## 3. Backlog técnico

- [x] Corregir el flag inexistente `--quiet` en `.devcontainer/devcontainer.json` (`2cb6be4`).
- [x] Re-medir benchmarks en hardware objetivo con repos masivos reales y actualizar la tabla de `README.md`.
- [ ] **Evolución de embeddings Tier 2 (calidad código + español manteniendo velocidad Model2Vec cero-C++):** añadir decodificación `F16` + campo configurable `embeddings_model` en `config.toml` para habilitar `minishlab/potion-code-16M-v2` (31 MB, CoIR 43.36 híbrido); evaluar/construir un modelo Model2Vec destilado + *fine-tuned* (`model2vec` + `tokenlearn` a partir de `google/embeddinggemma-2` o base multilingüe ES+EN+Código en ~32–50 MB `F16`) y soporte opcional Unigram (`potion-multilingual-128M`), validado con benchmark bilingüe español ↔ código en hardware objetivo.
- [ ] Evaluar wiring de hooks nativos en `Claude Code` (`~/.claude/settings.json`) y confirmar ruta estándar de reglas globales en `Pi`.
- [ ] Preparar publicación de release `v0.1.0` con binarios precompilados vía `cargo-dist`.

---

## 4. Criterios de verificación y mantenimiento

- **Tests:** ejecutar `cargo test --workspace` (63 tests) con 0 warnings; aplicar TDD estricto en bugs, parsers, resolución y persistencia.
- **Verificación aislada:** probar el binario release con `CODEATLAS_CACHE_DIR` y `CODEATLAS_DATA_DIR` temporales antes de modificar rutas en `~`, limpiando temporales al terminar.
- **Docs vivas:** mantener sincronizados `README.md`, `docs/CONTEXTO.md` y `docs/PLAN.md` tras cada hito o decisión arquitectónica relevante.

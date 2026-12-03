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

---

## 2. Despliegue y cierre completados

- [x] **Instalar binario y actualizar plugin global:** `./target/release/codeatlas` instalado atómicamente en `~/.local/bin/codeatlas` y `codeatlas setup antigravity` ejecutado (actualizados `hooks.json`, `rules/AGENTS.md` y `SKILL.md` con respaldo automático).
- [x] **Dogfooding de anotaciones sobre CodeAtlas (`~/.local/share/codeatlas/`):** nota de `dir:crates/codeatlas-core/src` refrescada y añadidas notas de dominio para `crates/codeatlas-parse/src`, `crates/codeatlas-graph/src`, `crates/codeatlas-view/src`, `crates/codeatlas-cli/src` y `viewer/src` (**6 activas / 0 stale**).
- [x] **Integrar en `main`:** rama `agent_map_automation_check` integrada en `main` por fast-forward (worktree conservado a petición del usuario).

---

## 3. Backlog técnico

- [ ] Corregir el flag inexistente `--quiet` en `.devcontainer/devcontainer.json` (`./target/release/codeatlas index --quiet || true`).
- [ ] Re-medir benchmarks en hardware objetivo tras `64aad39` + schema v4 + sanación incremental y actualizar la tabla de `README.md` con métricas medidas reales.
- [ ] Evaluar wiring de hooks nativos en `Claude Code` (`~/.claude/settings.json`) y confirmar ruta estándar de reglas globales en `Pi`.
- [ ] Preparar publicación de release `v0.1.0` con binarios precompilados vía `cargo-dist`.

---

## 4. Criterios de verificación y mantenimiento

- **Tests:** ejecutar `cargo test --workspace` (48 tests) con 0 warnings; aplicar TDD estricto en bugs, parsers, resolución y persistencia.
- **Verificación aislada:** probar el binario release con `CODEATLAS_CACHE_DIR` y `CODEATLAS_DATA_DIR` temporales antes de modificar rutas en `~`, limpiando temporales al terminar.
- **Docs vivas:** mantener sincronizados `README.md`, `docs/CONTEXTO.md` y `docs/PLAN.md` tras cada hito o decisión arquitectónica relevante.

# Plan de Trabajo — SkellyCode

## 1. Hitos completados (verificados en `origin/main` — `111/111` tests en verde)

- [x] **Fase 1 — MVP (`8226760`):** `skellycode-core`, `skellycode-parse`, CLI + MCP `stdio`, `setup`/`restore`/`uninstall` transaccional y `doctor` solo-lectura.
- [x] **Fase 2 — Grafo y políglota (`8f1e8c6`):** analítica `petgraph`, `bridge`, 13 lenguajes, canales evento/shader/env e indexado streaming Tier 2.
- [x] **Fase 3 — Visualización bajo demanda (`660d61a`):** visor HTML offline táctil, `--serve`, Mermaid vertical, `view` y `visual.auto_update` opt-in.
- [x] **Fases 4A–4D (`d004638`–`64aa02b`):** SkellyCode Vault (Lamport sync), MCP Streamable HTTP seguro (`Origin` 403 / `Bearer` 401), Model2Vec puro en Rust + RRF, `setup all`, metadatos `cargo-dist`/`binstall`, Dev Container feature y `README.md`.
- [x] **Proyección 4 etapas y visor ELK.js + SVG puro (`77f32f7`, `be198ad`):** condensación SCC + reducción transitiva, dock tipado y reemplazo de Cytoscape por ELK.js Blob Worker + SVG.
- [x] **Refactorización integral (`5955629`–`48579de`):** simplificación de los 5 crates (-54% a -62% LOC en `core`/`parse`/`graph`) manteniendo todos los tests en verde.
- [x] **Rendimiento y precisión políglota (`7f7f511`–`a16dfcd`):** carga masiva en frío, `RepoSessionCache` con watcher, guarda de CWD del plugin MCP, extracción de componentes TSX y correcciones Go/TS.
- [x] **Fidelidad del mapa y automatización de agentes (`c62b56f`):**
  - Schema v4 (`is_test`, `is_public`), parser v6, anclaje de subsistemas, resolución de imports Rust internos, exclusión de `[dev-dependencies]`/`tests/` del backbone y conteo/hash recursivo de anotaciones.
  - Poda de aristas colgantes y sanación incremental entre archivos; corrección de carrera en `DirWatcher`, `annotate_cached` y `config.toml` en fingerprint.
  - Inyección compacta en `SessionStart`, soporte multi-workspace/subcarpetas Git, offload en frío (>600 archivos), matcher `PostToolUse` CLI+IDE, reglas siempre activas en Antigravity/Codex/Claude y auditoría completa en `doctor`.
- [x] **Dogfooding en repos masivos reales (`ddbd0cf`–`61a8c53`):**
  - Validado sobre `microsoft/vscode` (19.5k f), `godotengine/godot` (4.6k f tras excluir `thirdparty/`), `kubernetes/kubernetes` (22.5k f tras excluir `vendor/`) y `rust-lang/rust` (41.8k f).
  - Parser v7 (recorrido iterativo, truncado UTF-8 seguro, TS ESM `.js`→`.ts` 9.1%→93.9%, JSONC `tsconfig`, multi-`go.mod` 11.0%→61.5%, exclusión `vendor/`/`thirdparty/`, filtro llamadas producción→test, `subsystem_of` monorepo).
  - Schema v5, carga masiva streaming 2-pasos, analítica CSR compacta + `rowid`, `bridge` compacto producción-primero, búsqueda Tier 2 con filtros estrictos (`0/10` fugas) + embedder cacheado, `overview` arquitectónico en repos masivos, `traverse` acotado, `view` HTML compacto, `IndexLock` para hooks (carrera 30s→18ms) y `RepoSessionCache` cálido (`0.5–0.8 ms` MCP).
- [x] **Rebranding integral a `SkellyCode` (`a865bcb`):**
  - Renombrado completo de los 5 crates (`skellycode-*`), binario `skellycode`, herramientas MCP (`skelly_*`), env vars (`SKELLYCODE_*`), rutas (`~/.cache/skellycode/`, `~/.local/share/skellycode/`, `.skellycode/`), visor ELK.js/SVG, skill, devcontainer feature y docs vivas.
- [x] **Fase 1 institucional (P0 — Security-by-Design & Privacy-by-Design):**
  - **Hito 1.1 (`625852f`):** Zero-egress por defecto en `search`/`index`, `SKELLYCODE_OFFLINE`/`HF_HUB_OFFLINE`, pinneado de modelos por commit SHA inmutable + SHA-256 en streaming solo `.safetensors`, espejos/CA/rutas locales en `models prefetch` y verificación `SHA256SUMS` + cosign opcional en `devcontainer-feature/skellycode/install.sh`.
  - **Hito 1.2 (`e5be599`):** `--allowed-root` / `SKELLYCODE_ALLOWED_ROOTS` con contención canónica en MCP, restricción de `output_path` en `skelly_view`, `.skellyignore`, contención de symlinks y denylist previa a lectura para archivos sensibles (`.env`, `.env.*`, claves/certificados, `.netrc`, `.npmrc`, credenciales).
  - **Hito 1.3 (`6b0fa56`):** sanitizador Unicode anti-IDPI (`sanitize.rs`), *Spotlighting* (`<untrusted_repo_data>`) en salidas/hooks y test de regresión OWASP MCP03 para definiciones estáticas de las 6 herramientas MCP.
  - **Hito 1.4 (`bdb7983`):** redacción dual de secretos en 2 etapas (prefiltro SIMD `aho-corasick` + reglas de alta confianza + entropía de Shannon), permisos `0700`/`0600` (`fs_sec.rs`), fallback NFS/SMB seguro (`$XDG_RUNTIME_DIR/skellycode` o `/tmp/skellycode-<uid>`), soporte opt-in SQLCipher (`encrypted-db` / `encrypted-db-system-openssl`) y hardening de `vault.rs` (cero secretos en `argv`, bloqueo de inyección de opciones).
  - **Hito 1.5 (`5931a8c`):** hardening de Streamable HTTP MCP (`Host`+`Origin` 403 en todas las rutas, token Bearer CSPRNG efímero en loopback, `MCP-Protocol-Version`, vinculación `Mcp-Session-Id`↔principal, límite de body 413, rate-limiting 429, audit log JSONL `0600`, OAuth 2.1 Resource Server RFC 9728 / RFC 8707) y visor offline con CSP SHA-256 estricto, eliminación de `new Function` y token de capacidad en `view --serve`.
- [x] **Fase 2 institucional (P1 — Paridad Multiplataforma Linux/macOS/Windows y Adopción Universal):**
  - **Hito 2.1 (`ff91816`):** MSRV Rust `1.91` (`rust-toolchain.toml`), `IndexLock` con `std::fs::File::lock()`/`try_lock()` (cero `unsafe`), `DirWatcher` multiplataforma con `notify-debouncer-mini` (Linux `inotify` filtrando `SKIP_DIRS` antes de registrar watches, macOS `FSEvents`, Windows `ReadDirectoryChangesW`) + diagnóstico en `doctor`, `dunce::canonicalize` + `normalize_path_key` en todo el workspace y `detect_unsafe_sqlite_fs` cross-OS (Linux/WSL2/macOS/Windows).
  - **Hito 2.2 (`c122238`):** cobertura universal de **9 harnesses** en `setup.rs` y `doctor.rs` (añadidos VS Code/Copilot, Cursor, Windsurf, Zed JSONC `context_servers` y Continue YAML modular), `skellycode setup --auto` y `skellycode init` (`.mcp.json` portable, `AGENTS.md`, `.cursor/mcp.json` y `.github/CODEOWNERS` opcionales).
  - **Hito 2.3 (`d1b2195`):** `aarch64-pc-windows-msvc` en `cargo-dist` y `cargo-binstall`, distribución npm nativa vía `optionalDependencies` sin `postinstall` (`npm/cli`, 6 paquetes plataforma, compatible `--ignore-scripts`) y manifiesto `server.json` para el Official MCP Registry (`2025-12-11`).
- [x] **Fase 3 institucional (P1 — Escala Institucional 200k–10M+ archivos, SCIP, VFS/Sparse, IDL y Multi-Repo):**
  - **Hito 3.1 (`5583e8e`):** capa de ingesta Protobuf SCIP (`skellycode ingest-scip`, `prost`, `Confidence::ExactScip`, `external_symbols`, sanitización/redacción de documentación).
  - **Hito 3.2 (`b285fe2`):** Schema v6 (`tombstones` + `search_trigram`), `skellycode snapshot export|import|status` (`VACUUM INTO` + SHA-256 fail-closed), overlay delta local apilado vía `ATTACH DATABASE ... AS base_snap` inmutable y `TransientGraph` acotado (`SKELLYCODE_MAX_BRIDGE_NODES`, default 250k).
  - **Hito 3.3 (`efafd49`):** detección automática VFS/Sparse (`EdenFs`, `CitC`, `GitSparseCheckout`), descubrimiento incremental impulsado por VCS (`git ls-files -v -z` omitiendo `S`/`s`, `git status --porcelain=v1 -z -uall`, fallback `hg status -0`), resolución cross-cone contra `base_snap.nodes`, exclusión de watcher recursivo en VFS y diagnóstico en `doctor`.
  - **Hito 3.4 (`eadd104`):** 4 lenguajes empresariales (**Kotlin, Swift, Scala, SQL**, parser v8), 5 manifiestos/build-graphs (**Bazel, CMake, Maven, Gradle, Terraform/HCL**), nodos puente IDL de primera clase (`.proto`, `.thrift`, `.graphql`, OpenAPI YAML/JSON -> `chan:idl:*` con enlace automático a código) y federación multi-repo (`FederatedWorkspace`, `find_bridge_federated`, `--workspace` en `search`/`traverse`/`bridge`).
  - **Hito 3.5 (`ccd9284`):** trait `Embedder` desacoplado, soporte `F16` en safetensors, `HttpLocalEmbedder` opt-in con guardas loopback/offline, índice vectorial cuantizado `int8`/binario (`vectors.q8` `0600`) y búsqueda literal por subcadenas FTS5 trigram (`search_substring` integrada en `search`).
- [x] **Ajuste de carga eager en Antigravity (`4391429`):** `upsert_antigravity_mcp_json` en `crates/skellycode-cli/src/setup.rs` activa `"eager": true` solo en `skelly_overview` y `skelly_search` para `Harness::Antigravity` (resto lazy), pule `MICRO_RULE_BODY` y agrega test unitario.

---

## 2. Fase 4 (P2: Supply Chain, Gobernanza de Equipos y Benchmarks A/B)

> **Regla general:** consultar los invariantes de [`docs/CONTEXTO.md`](CONTEXTO.md#invariantes-inviolables-no-romper) antes de editar código. Ejecutar en el orden listado abajo (`4.1` → `4.2` → `4.3` → opcional `4.4`), aplicando **TDD estricto** (test rojo → implementación mínima → refactor) y manteniendo 0 warnings.

### [x] Hito 4.1 — Pipeline CI de Supply Chain y Gobernanza de Dependencias (`8611bf8`, `b7e60aa`)

- **Objetivo:** blindar la compilación multiplataforma, la auditoría de dependencias/licencias y los artefactos de release reproducibles compatibles con `devcontainer-feature/skellycode/install.sh`.
- **Archivos involucrados:**
  - `deny.toml` en raíz (formato `cargo-deny` v2 verificado contra `Cargo.lock`).
  - `docs/ci-workflows/ci.yml` y `docs/ci-workflows/release.yml` (listos para mover con `mkdir -p .github/workflows && git mv docs/ci-workflows/*.yml .github/workflows/` en local porque el token OAuth MCP no tiene scope `workflow`).
  - `Cargo.toml`, `server.json` y `devcontainer-feature/skellycode/install.sh` alineados a `https://github.com/MarMv-nodev/SkellyCode`.

### [x] Hito 4.2 — CI Drift Check para equipos (`skellycode check`) (`3d79cfd`)

- **Objetivo:** permitir que equipos en PRs auditen automáticamente el *drift* de notas de dominio y referencias rotas **únicamente en los módulos/archivos tocados por el diff**, sin exigir re-anotar todo el repo ni frenar PRs por defecto.
- **Archivos involucrados:**
  - `crates/skellycode-core/src/drift.rs` y `crates/skellycode-core/src/lib.rs` (`extract_note_references`, `target_ids_for_touched_paths`, `reference_exists` + 3 tests unitarios).
  - `crates/skellycode-cli/src/check.rs` y `crates/skellycode-cli/src/main.rs` (subcomando CLI-only `Check`, validación anti-inyección en `--diff`, `--ci`, `--strict`, `--core-path`, `--json` + 5 tests TDD paralelos sin `unsafe`).

### [x] Hito 4.3 — Harness de Evaluación A/B Reproducible (`benchmarks/`) (`9b81d36`)

- **Objetivo:** ofrecer un *harness* reproducible y versionado en `benchmarks/` para medir cuantitativamente el impacto de SkellyCode frente a un baseline sin SkellyCode (**Control**: solo `grep`/`glob`/`read` vs **Treatment**: `+SkellyCode` CLI/MCP).
- **Archivos involucrados:**
  - `benchmarks/README.md`, `benchmarks/ab_harness.py`, `benchmarks/suites/{swebench_multilingual,featurebench,large_repos}.json` y `benchmarks/tests/test_ab_harness.py` (5/5 tests offline en verde + smoke `--dry-run` verificado).

### [ ] Backlog post-Fase 4 — Evolución de embeddings (`embeddings_model` y `SkellyEmbed`)

*(Ejecutar solo después de completar Hitos 4.1–4.3, o dejar listo como siguiente iteración).*
1. Añadir campo configurable `embeddings_model: Option<String>` en `ProjectConfig` (`crates/skellycode-core/src/notes.rs`, default `DEFAULT_LOCAL_MODEL`) y conectarlo en `embeddings.rs` / `ops.rs` aprovechando el decodificador `F16` ya implementado para soportar `minishlab/potion-code-16M-v2` (31 MB `F16`, CoIR 43.36 híbrido) manteniendo el pinneado SHA-256 fail-closed (requiere pinnear su commit SHA y SHA-256 reales).
2. Diseñar, destilar y entrenar **`SkellyEmbed`** (`model2vec` + `tokenlearn` a partir de `google/embeddinggemma-2` o base multilingüe ES+EN+Código en ~32–50 MB `F16`) con soporte opcional Unigram, validado con benchmark bilingüe español ↔ código.

---

## 3. Protocolo de trabajo para agentes externos (Gemini / GitHub)

Si continúas este repositorio de forma autónoma (p. ej. desde Gemini conectado por GitHub MCP), sigue estrictamente este flujo para que la auditoría final sea rápida y sin conflictos:

1. **Orden de ejecución:**
   - Leer primero [`docs/CONTEXTO.md`](CONTEXTO.md) (en especial los *Invariantes inviolables*) y este [`docs/PLAN.md`](PLAN.md).
   - Implementar en orden: **Hito 4.1** → **Hito 4.2** → **Hito 4.3** (y **4.4 `embeddings_model`** solo si sobra presupuesto y 4.1–4.3 están 100% verdes).
   - Hacer **1 commit atómico y descriptivo por hito** (mensajes Conventional Commits: `ci(...)`, `feat(cli): ...`, `feat(bench): ...`, `docs: ...`).
2. **Qué NO tocar / NO romper:**
   - No añadir una 7ª herramienta MCP ni alterar las firmas/descripciones estáticas de las 6 herramientas `skelly_*` (`crates/skellycode-cli/src/mcp.rs`).
   - No introducir dependencias C++ ni descargas de red implícitas en `search`/`index`.
   - No relajar permisos `0700`/`0600`, redacción de secretos, sanitización Unicode/Spotlighting ni validaciones `Host`/`Origin`.
   - No romper la configuración `"eager": true` de `skelly_overview`/`skelly_search` en `upsert_antigravity_mcp_json` (`setup.rs`, commit `4391429`).
   - No hacer force-push ni reescribir el historial existente de `main`.
3. **Verificaciones obligatorias antes de cerrar cada hito:**
   - Rust:
     ```bash
     cargo test --workspace --locked -q
     cargo clippy --workspace --all-targets --locked -- -D warnings   # si clippy está disponible
     cargo build --release --locked -p skellycode-cli
     ```
   - Benchmarks (en Hito 4.3):
     ```bash
     python3 -m unittest discover -s benchmarks/tests -v
     python3 benchmarks/ab_harness.py --dry-run --suite benchmarks/suites/large_repos.json --out /tmp/skellycode-ab-smoke
     ```
   - Verificar `git diff --stat` y actualizar `docs/CONTEXTO.md`, `docs/PLAN.md` y `README.md` (si aplica) al cerrar cada hito.
4. **Formato del resumen de entrega para auditoría final:**
   Al terminar, incluir un resumen estructurado con:
   - **Commits creados** (hash + mensaje).
   - **Archivos creados/modificados** agrupados por hito.
   - **Verificaciones ejecutadas** (comandos exactos, número total de tests Rust/Python pasados y warnings = 0).
   - **Límites/pendientes explícitos** (qué no pudo ejecutarse en el entorno remoto — p. ej. runners macOS/Windows o `cargo-deny` — y comandos exactos recomendados para re-verificar en local).

---

## 4. Criterios de verificación y mantenimiento

- **Tests:** ejecutar `cargo test --workspace` (base anterior: **111 tests**, +8 nuevos tests en Hito 4.2 = **119 tests Rust** + **5 tests Python** en `benchmarks/tests`) con 0 warnings; aplicar TDD estricto en seguridad, bugs, parsers, resolución y persistencia.
- **Verificación aislada:** probar el binario release con `SKELLYCODE_CACHE_DIR` y `SKELLYCODE_DATA_DIR` temporales antes de modificar rutas en `~`, limpiando temporales al terminar.
- **Docs vivas:** mantener sincronizados `README.md`, `docs/CONTEXTO.md` y `docs/PLAN.md` tras cada hito o decisión arquitectónica relevante.

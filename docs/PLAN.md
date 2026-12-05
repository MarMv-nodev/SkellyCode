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

## 2. Pendientes exactos — Fase 4 (P2: Supply Chain, Gobernanza de Equipos y Benchmarks A/B)

> **Regla general:** consultar los invariantes de [`docs/CONTEXTO.md`](CONTEXTO.md#invariantes-inviolables-no-romper) antes de editar código. Ejecutar en el orden listado abajo (`4.1` → `4.2` → `4.3` → opcional `4.4`), aplicando **TDD estricto** (test rojo → implementación mínima → refactor) y manteniendo 0 warnings.

### [ ] Hito 4.1 — Pipeline CI de Supply Chain y Gobernanza de Dependencias

- **Objetivo:** blindar la compilación multiplataforma, la auditoría de dependencias/licencias y los artefactos de release reproducibles compatibles con `devcontainer-feature/skellycode/install.sh`.
- **Archivos involucrados:**
  - Crear `deny.toml` en raíz.
  - Crear `.github/workflows/ci.yml`.
  - Crear `.github/workflows/release.yml`.
  - Alinear `repository` (y URLs de metadatos si aplica) en `Cargo.toml` línea 16 de `https://github.com/MarMV/skellycode` a `https://github.com/MarMv-nodev/SkellyCode`.
- **Requisitos técnicos:**
  1. **`deny.toml`:** política `cargo-deny` (formato v2) bloqueando CVEs/vulnerabilidades conocidas (`advisories`), fuentes desconocidas (`sources`) y permitiendo únicamente licencias OSI permisivas compatibles (`MIT`, `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `Unicode-3.0`, `Zlib`, `MPL-2.0` solo si alguna dependencia transitiva la requiere — verificar contra `Cargo.lock` real).
  2. **`.github/workflows/ci.yml`:**
     - Disparadores: `push` a `main` y `pull_request`. Permisos mínimos (`contents: read`).
     - Matriz multiplataforma: `ubuntu-latest`, `macos-latest`, `windows-latest` con Rust fijado vía `rust-toolchain.toml` (`1.91`).
     - Pasos por plataforma: `cargo test --workspace --locked`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, validación de `npm/cli/bin/skellycode.js` (`node --check`).
     - Job de seguridad (`ubuntu-latest`): `cargo-audit` y `cargo-deny check`.
     - Fijar acciones externas por SHA o versión mayor estable siguiendo buenas prácticas de supply chain.
  3. **`.github/workflows/release.yml`:**
     - Disparador: tags `v*` (y `workflow_dispatch` para pruebas). Permisos explícitos (`contents: write`, `id-token: write`, `attestations: write`).
     - Compilación multiplataforma (`x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, `x86_64-apple-darwin`, `aarch64-apple-darwin`, `x86_64-pc-windows-msvc`, `aarch64-pc-windows-msvc`) usando `cargo-auditable` (`cargo auditable build --release --locked`) y flags de reproducibilidad (`RUSTFLAGS="--remap-path-prefix=$PWD=."`).
     - Generación de `SHA256SUMS` con nombres de archivo compatibles con `devcontainer-feature/skellycode/install.sh`.
     - Generación de **SBOM** (CycloneDX y/o SPDX) con `cargo-cyclonedx` o `anchore/sbom-action`.
     - **GitHub Artifact Attestations** (`actions/attest-build-provenance`, SLSA Build Level 3) y firma keyless **Sigstore Cosign** (`cosign sign-blob` generando `.sig` / `.pem` o bundle verificable por `install.sh`).
- **Criterios de aceptación:**
  - YAML válidos y coherentes con `rust-toolchain.toml`, `Cargo.toml` y `devcontainer-feature/skellycode/install.sh`.
  - Si `cargo clippy` detecta cualquier warning existente en el workspace, corregirlo limpiamente sin debilitar lints ni romper los 111 tests.
  - `Cargo.toml` apunta al repositorio real `https://github.com/MarMv-nodev/SkellyCode`.

### [ ] Hito 4.2 — CI Drift Check para equipos (`skellycode check`)

- **Objetivo:** permitir que equipos en PRs auditen automáticamente el *drift* de notas de dominio y referencias rotas **únicamente en los módulos/archivos tocados por el diff**, sin exigir re-anotar todo el repo ni frenar PRs por defecto.
- **Archivos involucrados:**
  - `crates/skellycode-core/src/notes.rs` y/o `crates/skellycode-core/src/store.rs` (helpers puros de extracción de referencias citadas en notas y verificación contra nodos existentes).
  - `crates/skellycode-cli/src/main.rs` (subcomando `Check`).
  - `crates/skellycode-cli/src/ops.rs` (implementación de `cmd_check`, resolución de `git diff --name-only <range>`, filtrado por rutas tocadas y formateo humano + `--json`).
- **Requisitos técnicos:**
  1. **Interfaz CLI:**
     ```text
     skellycode check [--root <DIR>] [--ci] [--diff <BASE..HEAD>] [--strict] [--json] [--core-path <PREFIX>]...
     ```
     - `--diff <range>`: por defecto autodetecta archivos modificados vía `git diff --name-only <range>` (si se omite en `--ci`, usar `HEAD~1..HEAD` o fallback al diff del working tree si el repo tiene 1 solo commit). Validar que `<range>` no comience con `-` (prevenir inyección de opciones en `git`, igual que `vault.rs`).
     - `--core-path <PREFIX>` (repetible): cuando se usa con `--strict`, falla solo si el drift/referencia rota afecta a rutas bajo esos prefijos (útil para exigir rigor solo en directorios críticos).
  2. **Qué audita (acotado al diff):**
     - Mapea los archivos tocados en el diff a sus nodos `file:*` y sus directorios ancestros `dir:*`.
     - Detecta notas de dominio `[STALE]` (`is_stale = true`) cuyo `target_id` coincida con esos archivos o directorios ancestros.
     - Analiza el texto de las notas relevantes (especialmente `.skellycode/domains/*.md`) buscando referencias explícitas a rutas de archivo o símbolos (p. ej. `file:...`, `sym:...`, `dir:...`, o rutas en backticks `` `crates/.../foo.rs` `` / símbolos `foo::bar`) y verifica contra SQLite (`nodes` / `base_snap`) si siguen existiendo; reporta las referencias rotas como `broken_references`.
     - Aplica sanitización/redacción en salida (nunca filtrar secretos).
  3. **Modos y códigos de salida:**
     - **Advisory por defecto:** imprime reporte compacto (o JSON estructurado con `--json`) y devuelve **exit code `0`** incluso si hay hallazgos.
     - **`--strict`:** devuelve **exit code distinto de `0`** si hay al menos una nota `[STALE]` o referencia rota dentro del alcance (`--core-path` si se pasó, o todo el diff si no).
  4. **Invariante MCP:** `check` es un subcomando **solo CLI** (NO añadir una 7ª herramienta MCP; preservar el invariante de 6 herramientas estáticas).
- **Criterios de aceptación (TDD):**
  - Tests unitarios/integración en `skellycode-core` y `skellycode-cli` cubriendo:
    1. Repo con diff que edita un archivo bajo un directorio anotado → detecta nota `[STALE]` solo en el módulo tocado e ignora módulos no tocados.
    2. Nota en `.skellycode/domains/` citando un archivo/símbolo eliminado o renombrado → detecta `broken_references`.
    3. Modo advisory retorna `Ok`/exit `0`; modo `--strict` falla con error/exit non-zero; `--strict --core-path src/core` ignora drift fuera de `src/core`.
    4. Rechazo de `--diff` malicioso que empiece con `-` (ej. `--exec=...`).
    5. Salida `--json` válida y estable.

### [ ] Hito 4.3 — Harness de Evaluación A/B Reproducible (`benchmarks/`)

- **Objetivo:** ofrecer un *harness* reproducible y versionado en `benchmarks/` para medir cuantitativamente el impacto de SkellyCode frente a un baseline sin SkellyCode (**Control**: solo `grep`/`glob`/`read` vs **Treatment**: `+SkellyCode` CLI/MCP).
- **Archivos involucrados:**
  - `benchmarks/README.md` (protocolo metodológico, cómo correr smoke offline y benchmarks reales).
  - `benchmarks/ab_harness.py` (o módulo Python 3 stdlib sin dependencias pesadas) + `benchmarks/suites/` (definiciones declarativas de suites: `swebench_multilingual.json`, `featurebench.json`, `large_repos.json` para repos `>10k` archivos).
  - `benchmarks/tests/test_ab_harness.py` (tests unitarios ejecutables 100% offline con `python3 -m unittest`).
- **Requisitos técnicos:**
  1. **Arquitectura reproducible:**
     - Ejecuta pares `(Control, Treatment)` por tarea con semilla/configuración fija, registra trazas estructuradas en JSONL y genera un reporte comparativo JSON + Markdown.
     - **Métricas obligatorias:** `pass_at_1` (tasa de resolución), `input_tokens_per_resolved_task` (media y mediana), `estimated_cost_usd`, `agent_turns` y `total_latency_s`, más deltas porcentuales `Treatment vs Control`.
     - **Modo `--dry-run` / ejecutor mock offline:** permite validar todo el pipeline de agregación, métricas y renderizado de reportes sin requerir API keys ni red.
     - **Adaptador CLI/MCP pluggable:** interfaz limpia para conectar agentes reales (`claude`, `codex`, `antigravity` o comando externo configurable) pasando `SKELLYCODE_OFFLINE=1` y cachés temporales aislados.
- **Criterios de aceptación:**
  - `python3 -m unittest discover -s benchmarks/tests -v` pasa al 100% offline.
  - `python3 benchmarks/ab_harness.py --dry-run --suite benchmarks/suites/large_repos.json --out <tmp>` produce JSON y Markdown válidos con todas las métricas obligatorias.
  - Ningún script del harness requiere secretos hardcodeados ni escribe dentro del repo sin `--out` explícito.

### [ ] Backlog post-Fase 4 — Evolución de embeddings (`embeddings_model` y `SkellyEmbed`)

*(Ejecutar solo después de completar Hitos 4.1–4.3, o dejar listo como siguiente iteración).*
1. Añadir campo configurable `embeddings_model: Option<String>` en `ProjectConfig` (`crates/skellycode-core/src/notes.rs`, default `DEFAULT_LOCAL_MODEL`) y conectarlo en `embeddings.rs` / `ops.rs` aprovechando el decodificador `F16` ya implementado para soportar `minishlab/potion-code-16M-v2` (31 MB `F16`, CoIR 43.36 híbrido) manteniendo el pinneado SHA-256 fail-closed.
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

- **Tests:** ejecutar `cargo test --workspace` (base actual: **111 tests**, creciendo con cada hito de Fase 4) con 0 warnings; aplicar TDD estricto en seguridad, bugs, parsers, resolución y persistencia.
- **Verificación aislada:** probar el binario release con `SKELLYCODE_CACHE_DIR` y `SKELLYCODE_DATA_DIR` temporales antes de modificar rutas en `~`, limpiando temporales al terminar.
- **Docs vivas:** mantener sincronizados `README.md`, `docs/CONTEXTO.md` y `docs/PLAN.md` tras cada hito o decisión arquitectónica relevante.

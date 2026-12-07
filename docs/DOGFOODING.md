# SkellyCode Dogfooding Log

Strict map-first, route-by-route dogfooding audit comparing SkellyCode's generated graph (`overview`, `search`, `traverse`, `bridge`) against the actual repository.

---

## Round 1 — SkellyCode (`dogfooding_bug_fix_loop`)

**Scope:** All 24 directory routes from `skelly_overview` (`./`, `.devcontainer/`, `.github/workflows/`, `benchmarks/` + `suites/` + `tests/`, `crates/skellycode-cli/`, `crates/skellycode-core/`, `crates/skellycode-graph/` + `tests/`, `crates/skellycode-parse/`, `devcontainer-feature/skellycode/`, `npm/` + `cli/` + `cli/bin/` + `platforms/*`, `skills/skellycode/`).

**Discrepancies Found (12 engine bugs + 1 minor doc note):**

- **D1 (Critical) — Missing forward-incompatible `PRAGMA user_version` guard (`store.rs`):**
  - `SkellyStore::open` and `SkellyStore::open_read_only` silently proceed when `user_version > SCHEMA_USER_VERSION`, causing cryptic mid-query SQLite errors (e.g., `no such column: f.entity_id` when an older MCP server process queries a v7 DB).
  - **Fix:** Fail explicitly with an actionable schema-version error when `uv > SCHEMA_USER_VERSION`.
- **D2 (High) — `overview` silently drops files >12 per directory (`store.rs`):**
  - `crates/skellycode-core/src/ (13f, 362s)` only listed 12 files (`drift.rs`..`tokenizer.rs`), silently omitting `vault.rs` even at `token_budget=8000` with no `(+1 more files)` indicator.
  - **Fix:** Raise per-directory outline cap to 32 and always print `· ... (+N more files)` when `file_count > key_files.len()`.
- **D3 (High) — `overview` `langs:` header silently truncates beyond top 6 languages (`store.rs`):**
  - Reported `61 files` while listing only 6 languages summing to 55 files (silently hiding `toml`, `python`, `bash`, `javascript`).
  - **Fix:** Show up to 8 languages and append `, +K other (Mf)` when more languages exist so counts reconcile with `file_count`.
- **D4 (High) — `Cargo.toml` `[dev-dependencies]` internal path dep misclassified as `configures` (`indexer.rs`):**
  - `crates/skellycode-graph/Cargo.toml` emitted `configures -> crates/skellycode-parse/src/lib.rs` while external `dev-dependencies` (`tempfile`) emitted `imports`.
  - **Fix:** Use `EdgeKind::Imports` consistently for resolved internal `dev-dependencies` in both incremental (`resolve_bundle`) and cold bulk load (`resolve_pending`) paths.
- **D5 (High) — `Cargo.toml` ignores `[target.<cfg>.dependencies]` (`config_parse.rs`):**
  - `crates/skellycode-core/Cargo.toml` missed `libc` (`cfg(unix)`) and `windows-sys` (`cfg(windows)`).
  - **Fix:** Parse `[target.<cfg>.dependencies|dev-dependencies|build-dependencies]`.
- **D6 (High) — Missing manifest-to-entrypoint & workspace npm links (`config_parse.rs`, `resolver.rs`, `indexer.rs`):**
  - `Cargo.toml` did not link to its own crate entrypoint (`src/lib.rs`, `src/main.rs`, `[[bin]]`).
  - `npm/cli/package.json` ignored `optionalDependencies` (all 6 workspace `npm/platforms/*/package.json` packages) and `peerDependencies`, hardcoded `ext:npm:*` instead of resolving workspace packages, and ignored `bin`/`main`/`module` entrypoints (`npm/cli/bin/skellycode.js`).
  - **Fix:** Collect `npm_deps` across all 4 sections and `file_refs` for Cargo/npm entrypoints; resolve workspace npm packages via `RepoResolutionContext::resolve_npm_dep` and manifest file refs via `resolve_config_file_ref`.
- **D7 (High) — CommonJS `require(...)`, `process.env.FOO` / `import.meta.env.FOO`, and top-level JS/Python script calls missed (`treesitter.rs`):**
  - `npm/cli/bin/skellycode.js` had 0 imports (`require("node:child_process")`, `require("node:fs")`, `require("node:path")`), 0 env channels (`process.env.SKELLYCODE_BIN_OVERRIDE`), and no top-level call to `resolveBinary`.
  - **Fix:** Extract JS/TS `require(...)` / dynamic `import(...)` imports, `process.env.FOO` / `import.meta.env.FOO` / subscript env reads, and top-level module calls/channels.
- **D8 (Medium) — Rust `std::env::var_os` & Python `os.environ.get` missed as env data channels (`treesitter.rs`):**
  - `SKELLYCODE_ALLOWED_ROOTS` (`main.rs`), `COPILOT_HOME` and `XDG_CONFIG_HOME` (`setup.rs`) were missed because `classify_channel_call` only matched `getenv | var | env_var`.
  - **Fix:** Add `var_os | set_var | remove_var | lookupenv | get` when `contains_env_ignore_case(callee)`.
- **D9 (High) — Python internal import resolution & raw external import strings (`resolver.rs`):**
  - `benchmarks/tests/test_ab_harness.py` emitted `ext:import:import ab_harness` instead of resolving to `benchmarks/ab_harness.py`.
  - External Python imports emitted raw statements (`ext:import:from dataclasses import asdict, dataclass`) instead of clean top-level package names (`dataclasses`).
  - **Fix:** Walk ancestor directories in `resolve_python`, skip `__future__`, and add a `"python"` arm in `external_import_targets`.
- **D10 (Medium) — Config/Markdown/Shader symbols hardcoded to line `:1` (`config_parse.rs`):**
  - All Markdown headings, TOML sections, JSON keys, YAML keys/jobs, Dockerfile directives, and shader functions had `start_line = 1`.
  - **Fix:** Add `LineIndex` and real 1-based line number extraction for Markdown, TOML, JSON, YAML, Dockerfile, and shaders.
- **D11 (Medium) — Rust function calls & env reads inside macro `token_tree`s missed (`treesitter.rs`):**
  - `crates/skellycode-cli/src/main.rs#main` missed calls to `ops::run_index`, `ops::run_overview`, `ops::run_search`, `doctor::run_doctor`, `setup::run_setup`, etc. because they were inside `println!(...)` / `print!(...)` macro `token_tree`s.
  - **Fix:** Scan Rust `token_tree` children for `identifier` followed by `(...)` `token_tree` (filtering Rust keywords) and extract qualified env/channel calls.
- **D12 (Medium) — Rust `impl Trait for Type` dropped on cross-file/generic impls and never resolved internal traits (`treesitter.rs`, `indexer.rs`):**
  - `impl SeedResolver for SkellyStore` in `crates/skellycode-graph/src/bridge.rs` emitted `sym:bridge.rs#SkellyStore -> ext:trait:SeedResolver`, which was pruned as dangling because `SkellyStore` is defined in `store.rs`.
  - **Fix:** Defer `raw_impls` to `resolve_bundle` and `resolve_pending`, strip generic params/paths, resolve both type and trait against `symbol_candidates` (falling back to `ext:trait:<Trait>`).
- **Note (non-engine doc):** `npm/README.md:13` mentions `io.github.marmv/skellycode` whereas `npm/cli/package.json` and `server.json` use `io.github.marmv-nodev/skellycode`.

---

## Round 2 — SkellyCode (`dogfooding_bug_fix_loop`)

**Result:** **0 discrepancies** across all routes (62 files, 966 nodes, 2540 edges; `langs:` sums to 62; all 13 files of `crates/skellycode-core/src/` including `vault.rs` listed; all 12 Round 1 fixes verified via `overview`, `search`, `traverse`, `bridge`).
**Total SkellyCode rounds:** 2 (< 3 -> proceeding to **Piano**).

---

## Round 3 (Piano Round 1) — `/home/marmv/Dev/Piano` (Read-Only Target)

**Scope:** All 10 directory routes from `overview` (27 files, 278 nodes, 581 edges).

**Discrepancies Found (1 engine bug):**

- **P1 (High) — `is_js_callable_value` false positive on array/callback calls (`crates/skellycode-parse/src/treesitter.rs`):**
  - `const bracketLeft = LATAM_KEYBOARD_ROWS.upper.find((k) => k.code === 'BracketLeft')` (and `attempts`, `perfectAttempts`, `fullSongs`, `midis` in tests) were misclassified as `NodeKind::Callable` because `is_js_callable_value` descended into ANY `call_expression`'s arguments looking for an `arrow_function`.
  - **Fix:** Restrict `call_expression` recursion in `is_js_callable_value` to known callable-returning HOC/wrapper callees (`memo`, `forwardRef`, `lazy`, `useCallback`, `observer`, `defineComponent`, `defineStore`, `debounce`, `throttle`, `curry`, `createSelector`, `connect`, `with*`).

---

## Round 4 (Piano Round 2) — `/home/marmv/Dev/Piano` (Read-Only Target)

**Result:** **0 discrepancies** across all 10 directory routes (27 files, 268 nodes, 571 edges; bogus callable symbols `bracketLeft`, `attempts`, `perfectAttempts`, `drillPerfectAttempts`, `fullSongs`, `midis` eliminated; `createMemoryStorage` and React components/arrow functions preserved).
**Total rounds across SkellyCode (2) + Piano (2):** 4 (threshold `< 4` for Inkview not met -> dogfooding loop complete).

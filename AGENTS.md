# SkellyCode — Project Brain

Adaptive-scale, polyglot codebase graph & architectural navigation engine in Rust built **100% for AI coding agents** (Linux / macOS / Windows, MSRV Rust `1.91` pinned in `rust-toolchain.toml`, zero human UI layer).

## Architecture & Boundaries

4-crate DAG (`cli` → `graph` + `parse` → `core`; no reverse edges):
- **`crates/skellycode-core`**: Project identity (`identity.rs`, zero-subprocess steady-state `.git` discovery, `git_command` helper, `VfsMode::GitSparseCheckout`, cross-OS unsafe SQLite FS detection & relocation), owner-only `0700`/`0600` & symlink-safe `fs_sec.rs`, SQLite WAL + FTS5 + FTS5 trigram `SkellyStore` (schema v7, opt-in SQLCipher `--features encrypted-db`), compact lossless formatters (`format.rs`), 2-stage SIMD secret redaction (`redact.rs`), Unicode anti-IDPI sanitizer + `<untrusted_repo_data>` Spotlighting (`sanitize.rs`), local domain notes (`notes.rs`), and pure-Rust static `F32`/`F16` embeddings (`embeddings.rs`, built-in `SkellyEmbed-v1.1-256d`, `vectors.q8` sidecar, RRF).
- **`crates/skellycode-parse`**: Iterative Tree-sitter parser (17 languages, parser v10, 1 shared parser/thread + 2 s timeout), build/manifest/IDL/shader parsers (`config_parse.rs`), workspace/ESM/JSONC/multi-`go.mod`/IDL resolver with cached context (`resolver.rs`, `resolution_cache.rs`), `.skellyignore` + symlink containment + pre-read sensitive denylist, Git sparse-checkout discovery, and 2-pass streaming incremental indexer (`indexer.rs`).
- **`crates/skellycode-graph`**: Flat-CSR graph engine (zero `petgraph`), PageRank/$k$-core analytics (`analytics.rs`), and hub-damped cross-subsystem `bridge` with production-first anchor selection (`bridge.rs`).
- **`crates/skellycode-cli`**: Lazy-Tokio CLI (`main.rs`), sandboxed `stdio` MCP server (`mcp.rs`, 5 static tools), per-repo `RepoSessionCache` + `notify-debouncer-mini` watcher + `std::fs::File::lock()` `IndexLock` + lifecycle hooks (`ops.rs`), transactional 9-harness `setup`/`restore`/`uninstall` (`setup.rs`), and read-only `doctor` (`doctor.rs`).
- **Distribution & evals**: `skills/skellycode/SKILL.md`, `npm/` (zero-`postinstall` `optionalDependencies`), `server.json` (MCP Registry), `devcontainer-feature/skellycode/`, `benchmarks/` (offline Python stdlib A/B harness), `deny.toml`, `.github/workflows/{ci,release}.yml`.

## Non-Mechanical Invariants

1. **Pure-Rust single binary, zero C++ runtimes:** Never introduce ONNX Runtime, `llama.cpp`, `petgraph`, Node.js, or human HTML/JS/CSS viewers. Keep MSRV `1.91`.
2. **100% local, individual, single-repo & zero repo clutter:** Derived caches live only in `~/.cache/skellycode/projects/<id>/worktrees/<wt-hash>/graph.db` and personal notes in `~/.local/share/skellycode/projects/<id>/domains/*.md`. Never write `.skellycode/` or project files into indexed repos.
3. **Zero-egress by default:** `index`, `overview`, `search`, `traverse`, `bridge`, and `annotate` must never perform silent network requests; strictly honor `SKELLYCODE_OFFLINE=1` and `HF_HUB_OFFLINE=1`. Only explicit `skellycode models prefetch` fetches SHA-256-verified `.safetensors`/`tokenizer.json`.
4. **5 static MCP tools (OWASP MCP03):** `skelly_overview`, `skelly_search`, `skelly_traverse`, `skelly_bridge`, `skelly_annotate` and their descriptions/schemas are compile-time static (guarded by regression tests in `mcp.rs`). Never add dynamic repo data to tool metadata or expand the tool set.
5. **Fail-closed security & privacy:** Apply Unicode IDPI sanitization + `<untrusted_repo_data>` Spotlighting and dual-point secret redaction (ingestion, output, MCP errors). Enforce owner-only `0700`/`0600` via `fs_sec.rs` and canonical `--allowed-root` containment in MCP.
6. **Cross-platform & sparse-checkout safety:** Use `dunce::canonicalize` (enforced by `clippy.toml` `disallowed-methods`), `skellycode_core::git_command` (enforced by `setup.rs` guardrail test so Git hook env vars never leak), `normalize_path_key`, `std::fs::File::lock()`, and `notify-debouncer-mini`. In `GitSparseCheckout` repos, never walk the full tree or attach a recursive watcher.
7. **Storage compatibility:** Preserve SQLite `user_version = 7` forward-compat fail-closed guard (`uv > 7`), legacy `config.toml` / frontmatter read compatibility, and `PARSER_VERSION` bumps whenever AST/resolution output changes.

## Verification Commands

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked -- --quiet
cargo deny check
cargo audit --db /tmp/skellycode-audit-db
node --check npm/cli/bin/skellycode.js
python3 -m unittest discover -s benchmarks/tests -q
```

- **Live CLI + MCP runtime verification:** see [`.agents/skills/verify-app/SKILL.md`](.agents/skills/verify-app/SKILL.md) (`python3 .agents/skills/verify-app/scripts/verify.py --all`).
- **Platform/feature prerequisites:** macOS (`FSEvents`, Darwin `statfs`) and Windows (`ReadDirectoryChangesW`, `GetDriveTypeW`) `#[cfg]` paths run on GitHub Actions runners; full `--features encrypted-db` C compilation requires `perl-FindBin` or `openssl-devel`.

## Post-Merge Local Sync

After each merge to `main` (in the main checkout, after `git pull --ff-only origin main`), rebuild and atomically install `~/.local/bin/skellycode`, then run `doctor`:

```bash
cargo build --release --locked -p skellycode-cli --bin skellycode && \
  mkdir -p ~/.local/bin && \
  tmp="$(mktemp ~/.local/bin/.skellycode.XXXXXX)" && \
  (install -m 0755 target/release/skellycode "$tmp" && mv -f "$tmp" ~/.local/bin/skellycode || { rm -f "$tmp"; exit 1; }) && \
  ~/.local/bin/skellycode doctor
```

Atomic `mv -f` avoids `ETXTBSY` for active MCP stdio servers (they pick up the new binary on restart). Keep only `~/.local/bin/skellycode` (avoid stale `~/.cargo/bin/skellycode`).

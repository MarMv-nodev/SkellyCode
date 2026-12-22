# SkellyCode — Project Brain

Adaptive-scale, polyglot codebase graph & architectural navigation engine in Rust built **100% for AI coding agents** (Linux / macOS / Windows, MSRV Rust `1.91` pinned in `rust-toolchain.toml`, zero human UI layer).

## Architecture & Boundaries

4-crate DAG (`cli` → `graph` + `parse` → `core`; no reverse edges):
- **`crates/skellycode-core`**: Identity (`identity.rs`, `.git` + `git_command`, `VfsMode::GitSparseCheckout`/`OsProfile`), `0700`/`0600` & symlink-safe `fs_sec.rs`, SQLite WAL + FTS5 + trigram `SkellyStore` (schema v7), `ScaleTier` (`model.rs`), compact formatters (`format.rs`), 2-stage SIMD redaction (`redact.rs`), IDPI sanitizer + `<untrusted_repo_data>` (`sanitize.rs`), notes (`notes.rs`), and pure-Rust embeddings (`embeddings.rs`, `SkellyEmbed-v1.1-256d`, `vectors.q8`, RRF).
- **`crates/skellycode-parse`**: Iterative Tree-sitter (17 langs, parser v13, 2 s timeout), manifest/IDL/shader/OS parsers (`config_parse.rs`, `os_parse.rs`), resolver (`resolver.rs`, `resolution_cache.rs`), `.skellyignore` + sensitive denylist, sparse-checkout & multi-root OS discovery (`indexer.rs`).
- **`crates/skellycode-graph`**: Flat-CSR graph (zero `petgraph`), PageRank/$k$-core (`analytics.rs`), hub-damped `bridge` (`bridge.rs`).
- **`crates/skellycode-cli`**: Lazy-Tokio CLI (`main.rs`), sandboxed `stdio` MCP (5 static tools, `mcp.rs`), `RepoSessionCache` + `notify-debouncer-mini` + `IndexLock` + hooks (`ops.rs`), 9-harness `setup`/`restore`/`uninstall` (`setup.rs`), read-only `doctor` (`doctor.rs`).
- **Skills, evals & CI**: `skills/skellycode/SKILL.md`, `benchmarks/`, `deny.toml`, `.github/workflows/ci.yml`.

## Non-Mechanical Invariants

1. **Pure-Rust single binary, zero C++ runtimes:** Never introduce ONNX Runtime, `llama.cpp`, `petgraph`, Node.js, or human HTML/JS/CSS viewers. Keep MSRV `1.91`.
2. **100% local, individual, single-repo & zero repo clutter:** Derived caches live only in `~/.cache/skellycode/projects/<id>/worktrees/<wt-hash>/graph.db` and personal notes in `~/.local/share/skellycode/projects/<id>/domains/*.md`. Never write `.skellycode/` or project files into indexed repos.
3. **Zero-egress by default:** `index`, `overview`, `search`, `traverse`, `bridge`, and `annotate` must never perform silent network requests; strictly honor `SKELLYCODE_OFFLINE=1` and `HF_HUB_OFFLINE=1`. Only explicit `skellycode models prefetch` fetches the SHA-256-verified built-in `.safetensors`/`tokenizer.json` over HTTPS.
4. **5 static MCP tools (OWASP MCP03):** `skelly_overview`, `skelly_search`, `skelly_traverse`, `skelly_bridge`, `skelly_annotate` and their descriptions/schemas are compile-time static (guarded by regression tests in `mcp.rs`). Never add dynamic repo data to tool metadata or expand the tool set.
5. **Fail-closed security & privacy:** Apply Unicode IDPI sanitization + `<untrusted_repo_data>` Spotlighting and dual-point secret redaction (ingestion, output, MCP errors). Enforce owner-only `0700`/`0600` via `fs_sec.rs` and canonical `--allowed-root` containment in MCP.
6. **Cross-platform & sparse-checkout safety:** Use `dunce::canonicalize` (enforced by `clippy.toml` `disallowed-methods`), `skellycode_core::git_command` (enforced by `setup.rs` guardrail test so Git hook env vars never leak), `normalize_path_key`, `std::fs::File::lock()`, and `notify-debouncer-mini`. In `GitSparseCheckout` repos, never walk the full tree or attach a recursive watcher.
7. **Storage compatibility:** Preserve SQLite `user_version = 7` forward-compat fail-closed guard (`uv > 7`), legacy `config.toml` / frontmatter read compatibility, and `PARSER_VERSION` bumps whenever AST/resolution output changes.
8. **Scale tiers (`tier1`/`tier2`/`tier3`):** Always derive tier labels and behavior from `ScaleTier` constants/policy methods (`auto_outlines`, `background_cold_index`, `batches_incremental_analytics`); never use magic file-count thresholds.
9. **OS profiles (`VfsMode::OsProfile`):** Opt-in via local `profiles/<name>.toml`; MCP only with explicit `--profile` + `--allowed-root`; never watch `/etc`/`/usr` or rescan every 2 s; hard OS denylist is non-overridable; never follow symlinks, cross `st_dev`, index pseudo/network FS, or invoke `sudo`/system commands.

## Verification Commands

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked -- --quiet
cargo deny check
cargo audit --db /tmp/skellycode-audit-db
python3 -m unittest discover -s benchmarks/tests -q
```

- **Live CLI + MCP runtime verification:** see [`.agents/skills/verify-app/SKILL.md`](.agents/skills/verify-app/SKILL.md) (`python3 .agents/skills/verify-app/scripts/verify.py --all`).
- **Platform prerequisites:** macOS (`FSEvents`) and Windows (`ReadDirectoryChangesW`) `#[cfg]` paths run on GitHub Actions runners.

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

# SkellyCode

**Adaptive-scale, polyglot codebase graph & architectural navigation engine built in Rust for AI coding agents** — cross-platform (**Linux / macOS / Windows**, MSRV Rust `1.91`), harness-agnostic (**Antigravity, Codex CLI, Claude Code, Pi, VS Code / GitHub Copilot, Cursor, Windsurf, Zed, Continue**), with strict per-project isolation, low RAM on modest laptops, and on-demand visual maps.

## Why SkellyCode?

- **Agent-first, zero boilerplate:** Fixed opinionated 4-level graph schema exposed through **6 orthogonal tools** (CLI = MCP `stdio` = MCP `Streamable HTTP`) so agents never waste tokens grepping blindly or inventing mapping scripts.
- **Scales adaptively from 15 files to 200k–10M+ files:**
  - **Tier 0 (`< 100 files`):** SQLite WAL + automatic per-file public symbol outlines (~1–2k tokens), zero embeddings.
  - **Tier 1 (`100 – 5,000 files`):** Disk-backed SQLite WAL + code-aware FTS5 BM25 + FTS5 trigram substring search (mid-token fragments & error codes) + compact CSR graph analytics (PageRank, $k$-core, structurally anchored subsystems), zero embeddings downloaded.
  - **Tier 2 (`> 5,000 files`):** Streaming chunked indexing + code-aware FTS5 BM25 + FTS5 trigram substring search + **zero-egress pluggable semantic embedding architecture** (no default weights bundled; decoupled `Embedder` trait, pure-Rust `F32`/`F16` safetensors loader with immutable commit SHA + streaming SHA-256 manifest verification via `SKELLYCODE_MODEL_MANIFEST`, opt-in loopback `HttpLocalEmbedder` for Ollama/vLLM, `0600` quantized `int8` sidecar `vectors.q8`, and Reciprocal Rank Fusion).
  - **Monorepo & Multi-Repo Scale:** Compiler-exact **SCIP Protobuf** overlay (`skellycode ingest-scip`, `Confidence::ExactScip`), **CI Prebuilt Snapshots + Local Delta Overlay** (`skellycode snapshot export|import|status`, `ATTACH DATABASE` + tombstones, bounded `TransientGraph`), automatic **VFS / Sparse-Checkout** detection (`.eden`, `.citc`, `core.sparseCheckout=true` with VCS-driven discovery and cross-cone resolution over CI snapshots), and **Multi-Repo Federation** (`--workspace .skellycode/workspace.toml` unifying shared IDL/event/env channels across repos).
- **Security-by-Design & Privacy-by-Design (OWASP MCP03/MCP06 & air-gap ready):**
  - **Zero-egress default & cryptographic model pinning:** No silent downloads in `search`/`index`; strict `SKELLYCODE_OFFLINE=1` / `HF_HUB_OFFLINE=1`; `.safetensors`-only with streaming SHA-256 verification and private mirror/CA/local-dir support.
  - **Path sandboxing & pre-read sensitive denylist:** Repeatable `--allowed-root` (`SKELLYCODE_ALLOWED_ROOTS`) canonical containment for MCP, safe `skelly_view` output paths (disabled in remote HTTP), `.skellyignore`, symlink containment, and pre-read exclusion of `.env`/`.env.*`, keys/certs (`*.pem`, `*.key`, `*.p12`, `id_rsa*`), `.netrc`, `.npmrc`, and credentials files.
  - **Anti-IDPI & dual-point secret redaction:** Static compile-time MCP tool definitions, Unicode Tags/BiDi/zero-width sanitizer + `<untrusted_repo_data>` Spotlighting framing, and 2-stage SIMD (`aho-corasick`) + Shannon entropy redaction at both ingestion and output.
  - **Least-privilege storage & hardened transports:** Owner-only `0700`/`0600` permissions on caches/DB/WAL/SHM/HTML/vault, safe NFS/SMB cache relocation (`$XDG_RUNTIME_DIR/skellycode` or `/tmp/skellycode-<uid>`), opt-in SQLCipher encryption at rest (`--features encrypted-db`), zero-argv-secret Vault Git sync, strict SHA-256 CSP offline viewer (zero `new Function`, capability token on `--serve`), and hardened Streamable HTTP MCP (Host+Origin 403, auto CSPRNG loopback Bearer token, `MCP-Protocol-Version`, `Mcp-Session-Id` principal binding, body/rate limits, `0600` JSONL audit log, and OAuth 2.1 Resource Server RFC 9728/8707).
- **Zero-touch agent automation:**
  - Persistent MCP servers keep a warm `RepoSessionCache` guarded by a cross-platform debounced native watcher (`notify-debouncer-mini`: Linux `inotify`, macOS `FSEvents`, Windows `ReadDirectoryChangesW`) + SQLite WAL + `config.toml`/annotation fingerprinting (filtering ignored dirs before watching, instant warm queries).
  - Incremental indexing automatically prunes dangling internal edges and heals cross-file imports/calls when files are added, renamed, or deleted.
  - Antigravity lifecycle hooks (`SessionStart` + `PostToolUse` across CLI and IDE file-edit tools) use cross-platform `std::fs::File::lock()`/`try_lock()` on `index.lock`, refresh all open code workspaces (offloading cold repos `> 600` files to background), and inject a compact `SessionStart` status cue with exact `project_root` and `[STALE]` note reminders.
  - Transactional `skellycode setup --auto` (or `<harness|all>`) wires MCP configs, `SKILL.md`, and always-on rules across **9 harnesses** (`antigravity`, `codex`, `claude`, `pi`, `vscode`/`copilot`, `cursor`, `windsurf`, `zed`, `continue`); `skellycode init` scaffolds portable `.mcp.json`, `AGENTS.md`, and optional `.cursor/mcp.json` + `.github/CODEOWNERS` in under 30 seconds.
- **Cross-subsystem concept localization (`bridge`):** Connects distant concepts (e.g. `VehiclePhysics` ↔ `GrassBend.hlsl`) across code, event buses (`emit`/`subscribe`), env keys, and GPU shaders using hub-damped Dijkstra — or surfaces the **nearest shared architectural substrate** when wiring a brand-new feature.
- **17 languages + build systems + IDL contracts + shaders:** Rust, Python, JavaScript, TypeScript, TSX, Bash, C, C++, C#, Go, Java, Ruby, PHP, **Kotlin, Swift, Scala, SQL** + native parsers for `Cargo.toml`, `package.json`, TOML, JSON, YAML, Markdown, `Dockerfile`, HLSL/GLSL/WGSL shaders, **Bazel (`BUILD`/`*.bzl`), CMake, Maven (`pom.xml`), Gradle, Terraform/HCL**, and first-class **IDL bridge contracts** (`.proto`/gRPC, `.thrift`, `.graphql`, OpenAPI YAML/JSON).
- **3-tier persistence & strict project isolation:**
  - Derived SQLite WAL caches live strictly outside Git in `~/.cache/skellycode/projects/<project-id>/worktrees/<wt-hash>/graph.db` (portable ID via normalized remote URL → non-shallow root commit → ULID, guarded by cross-platform FS checks against NFS/SMB/FUSE/WSL2 `/mnt/`).
  - **Tier 1 — Solo Local *(default)*:** `~/.local/share/skellycode/` (zero files added to repos).
  - **Tier 2 — Solo Synced Multi-PC / Remote / Mobile (*SkellyCode Vault*):** `skellycode vault init <private-git-repo>` syncs plain-text notes privately across laptops, devboxes, and cloud sandboxes with deterministic Lamport-clock merging (zero `<<<<<<<` conflict markers).
  - **Tier 3 — Team Shared (`.skellycode/`):** `skellycode mode team` versions compact domain Markdown+YAML cards in Git, overlaid automatically with personal notes.
- **On-demand visualization (desktop + mobile):** Off by default (`visual.auto_update = false`). Run `skellycode view` for a self-contained 100% offline **ELK.js Layered orthogonal + pure SVG** architecture viewer (Focus + Context spotlight, 1/2-hop Trail isolation, transitive reduction, typed Standalone/Config/Docs dock, TB/LR flow toggle, light/dark themes), `--format mermaid` for a bounded vertical `flowchart TD`, or `--serve` for local/Tailscale phone access.

## Architecture (generated by `skellycode view --format mermaid`)

```mermaid
flowchart TD
  N0["crates/skellycode-core"]
  N1["crates/skellycode-cli"]
  N2["crates/skellycode-parse"]
  N3["crates/skellycode-graph"]
  N4["crates/skellycode-view"]
  N2 -->|"5 refs"| N0
  N3 -->|"3 refs"| N0
  N1 -->|"2 refs"| N3
  N1 -->|"2 refs"| N2
  N1 -->|"2 refs"| N4
  N4 -->|"2 refs"| N0
  %% +5 standalone/config/docs subsystems omitted from backbone diagram
```

## Repository Layout

| Path | Responsibility |
| :--- | :--- |
| [`crates/skellycode-core`](crates/skellycode-core) | Zero-subprocess Git identity + VFS/sparse detection (`EdenFS`/`CitC`/`GitSparseCheckout`), SQLite WAL+FTS5+Trigram store (schema v6, `ATTACH DATABASE` stacked snapshots + tombstones, opt-in SQLCipher), pure drift & broken-reference auditing (`drift.rs`), multi-repo `FederatedWorkspace`, tokenizer, 2-stage secret redaction, Unicode IDPI sanitizer + Spotlighting, owner-only `0700`/`0600` FS security helpers, 3-tier annotations, hardened Vault sync, and decoupled `Embedder` seam (`F32`/`F16` safetensors, `HttpLocalEmbedder`, `vectors.q8` `int8`/binary index, RRF). |
| [`crates/skellycode-parse`](crates/skellycode-parse) | Iterative Tree-sitter polyglot parser (17 languages + build systems + IDL contracts + shaders, parser v8), Protobuf SCIP ingestion (`Confidence::ExactScip`), workspace/ESM/JSONC/multi-`go.mod`/IDL resolver, VCS-driven VFS/sparse discovery, `.skellyignore` + symlink containment + pre-read sensitive denylist, and true 2-pass streaming incremental indexer. |
| [`crates/skellycode-graph`](crates/skellycode-graph) | Compact CSR analytics (PageRank, $k$-core) and hub-damped cross-subsystem & multi-repo federated `bridge` (`find_bridge_federated`) with production-first anchor resolution. |
| [`crates/skellycode-view`](crates/skellycode-view) & [`viewer/`](viewer) | 4-stage deterministic architecture projection (SCC + transitive reduction + bounded HTML edge payload), vertical Mermaid renderer, and strict SHA-256 CSP offline ELK.js + SVG viewer (zero `new Function`). |
| [`crates/skellycode-cli`](crates/skellycode-cli) | Unified CLI (including diff-scoped `skellycode check --ci` drift/reference auditing), sandboxed stdio & hardened Streamable HTTP MCP servers (Host/Origin 403, ephemeral loopback Bearer / OAuth 2.1 RS, session binding, body/rate limits, audit log), cross-platform `notify` debounced session cache, `std::fs::File::lock()` lifecycle hooks, transactional 9-harness `setup`/`--auto`/`init`/`restore`/`uninstall`, and read-only `doctor`. |
| [`benchmarks/`](benchmarks) | Reproducible Control-vs-Treatment A/B evaluation harness (`ab_harness.py`), 3 declarative suites (`swebench_multilingual`, `featurebench`, `large_repos`), and offline unit tests. |
| [`skills/skellycode/`](skills/skellycode) | Canonical agent workflow skill (`SKILL.md`). |
| [`npm/`](npm), [`devcontainer-feature/`](devcontainer-feature), [`server.json`](server.json) | Zero-`postinstall` native npm `optionalDependencies` packages (`@skellycode/cli`), Dev Container feature (SHA-256 + optional Cosign verification), and Official MCP Registry manifest. |
| [`.github/workflows/`](.github/workflows), [`deny.toml`](deny.toml) | Multiplatform CI (`ubuntu`/`macos`/`windows`, Clippy, `cargo-deny`, `cargo-audit`, benchmarks) and reproducible Release pipeline (`cargo-auditable`, CycloneDX/SPDX SBOM, SLSA Level 3 Artifact Attestations, Sigstore Cosign, `SHA256SUMS`). |

## Quickstart

```bash
# Build from source (only rustc + gcc required; no clang, no g++, no Node.js needed)
cargo build --release -p skellycode-cli

# Wire cleanly into all detected coding harnesses (transactional backup + auto-rollback + --dry-run)
./target/release/skellycode setup --auto --dry-run
./target/release/skellycode setup --auto       # or: antigravity | codex | claude | pi | vscode | cursor | windsurf | zed | continue | all

# Sub-30s portable repository onboarding (.mcp.json + AGENTS.md + optional .cursor/mcp.json & CODEOWNERS)
./target/release/skellycode init --dry-run
./target/release/skellycode init --with-cursor --with-codeowners

# Read-only diagnostics (binary, cache FS, native watcher health, DB + notes, and all 9 harnesses)
./target/release/skellycode doctor

# Safe rollback or removal
./target/release/skellycode restore --list
./target/release/skellycode uninstall antigravity --dry-run
```

## Dual-Surface Interface (CLI = MCP)

| Operation | CLI Command | MCP Tool |
| :--- | :--- | :--- |
| Architectural overview | `skellycode overview` | `skelly_overview` |
| Hybrid code + note search | `skellycode search "<query>"` | `skelly_search` |
| Bounded graph traversal | `skellycode traverse <entity>` | `skelly_traverse` |
| Cross-subsystem bridge | `skellycode bridge --from A --to B` | `skelly_bridge` |
| Hash-anchored domain note | `skellycode annotate <id> --summary "..." --tag t` | `skelly_annotate` |
| On-demand visual map | `skellycode view [--format html\|mermaid\|compact] [--serve]` | `skelly_view` |

### Multi-Machine, Remote & Mobile Commands

```bash
# Multi-PC / remote private sync (plain text only, zero repo clutter)
skellycode vault init git@github.com:<you>/skellycode-vault.git
skellycode vault sync

# Switch a repo to Team Shared (.skellycode/domains/*.md) or back to Solo
skellycode mode team
skellycode mode solo

# Secure MCP Streamable HTTP (127.0.0.1 default, Host/Origin 403, auto ephemeral Bearer or OAuth 2.1 RS)
skellycode serve --http --port 7879 --allowed-root /path/to/repo --allow-host mybox.tailnet.ts.net

# Optional bring-your-own pinned semantic model (zero-egress by default; SHA-256 + commit SHA verified)
skellycode models status
SKELLYCODE_MODEL_MANIFEST=/path/to/manifest.json skellycode models prefetch --model <org/model> --from-dir /offline/mirror/<model>

# Large-Scale Monorepos: SCIP overlay, CI prebuilt snapshots, multi-repo federation & PR drift check
skellycode ingest-scip index.scip
skellycode snapshot export --out /ci/monorepo.db
skellycode snapshot import /ci/monorepo.db --sha256 <digest>
skellycode snapshot status
skellycode bridge --workspace .skellycode/workspace.toml --from Checkout --to Charge
skellycode check --ci --diff origin/main..HEAD --strict --core-path crates/skellycode-core --json
```

## Real Hardware Benchmarks (Intel i5-8250U, 7.5 GiB RAM, Linux NVMe)

Measured on real massive open-source repositories (schema v5, parser v7, streaming 2-pass cold load, compact CSR analytics & bridge, dynamic `inotify` MCP session cache):

| Workload | Measured Time | Peak RSS RAM* |
| :--- | ---: | ---: |
| Cold index — `godotengine/godot` (4,623 files, 73k nodes, Tier 1) | **15.4 s** | **377 MB** |
| Cold index — `kubernetes/kubernetes` (22,522 files, 201k nodes, Tier 2) | **26.1 s** | **646 MB** |
| Cold index — `rust-lang/rust` (41,833 files, 303k nodes, Tier 2) | **28.4 s** | **754 MB** |
| Warm no-op index — 0 files changed (`godot` / `rust`) | **62 ms / 449 ms** | **13.7 MB / 37.3 MB** |
| Incremental 1-file edit + `PostToolUse` hook (`godot` / `k8s` / `rust`) | **0.73 s / 1.47 s / 1.62 s** | **193–334 MB** |
| Persistent MCP warm `skelly_overview` / `skelly_traverse` (`vscode`, `k8s`, `rust`) | **0.5–0.8 ms** | **244–323 MB** |
| Persistent MCP warm `skelly_bridge` (`vscode`, `k8s`, `rust`) | **183–322 ms** | **527–604 MB** |
| Offline ELK.js + SVG HTML generation (`godot` / `rust`, bounded payload) | **0.52 s / 2.14 s** | **2.0–2.5 MB HTML** |

> *Note:* Linux `Max RSS` includes SQLite's read-only `PRAGMA mmap_size` page cache (up to 256 MB on large DBs); private heap during `rust-lang/rust` cold indexing is ~500 MB (~77 MB on 1-file edits). Browser ELK.js Layered orthogonal layout runs off-main-thread in a Blob Web Worker (15–370 ms).

## License

Licensed under the [Apache License, Version 2.0](LICENSE).

# SkellyCode

**Adaptive-scale, polyglot codebase graph & architectural navigation engine built in Rust for AI coding agents** — cross-platform (**Linux / macOS / Windows**, MSRV Rust `1.91`), harness-agnostic (**Antigravity, Codex CLI, Claude Code, Pi, VS Code / GitHub Copilot, Cursor, Windsurf, Zed, Continue**), with strict per-project isolation and low RAM on modest laptops.

## Why SkellyCode?

- **Agent-first, zero boilerplate:** Fixed opinionated 4-level graph schema exposed through **5 orthogonal tools** (CLI = MCP `stdio`) so agents never waste tokens grepping blindly or inventing mapping scripts.
- **100% local, individual & zero repo clutter:** Derived SQLite WAL caches live strictly outside Git in `~/.cache/skellycode/projects/<project-id>/worktrees/<wt-hash>/graph.db`, and personal domain notes live in `~/.local/share/skellycode/projects/<project-id>/domains/`. Each machine installs SkellyCode and maintains its own fresh local map.
- **Scales adaptively across 3 behavioral tiers (all tiers share SQLite WAL + code-aware FTS5 BM25 + FTS5 trigram substring search + optional zero-egress local hybrid RRF via built-in SkellyEmbed-v1.1-256d, Apache-2.0, `51.4 MiB` `F16` WordPiece, ES↔EN + code, verified via streaming SHA-256 + `size_bytes`):**
  - **Tier 1 (`≤ 99 files`):** Automatic per-file public symbol outlines in `overview` (without `--outlines`) + synchronous cold indexing in lifecycle hooks.
  - **Tier 2 (`100 – 5,000 files`):** Compact `overview` (directory atlas when `dirs <= max_dirs`, subsystem roll-up when `dirs > max_dirs`) + eager incremental PageRank/$k$-core analytics on every change + background cold indexing in lifecycle hooks.
  - **Tier 3 (`> 5,000 files`):** Compact `overview` (same `max_dirs` roll-up rule) + batched incremental analytics (deferred until 25 edits accumulate) + background cold indexing in lifecycle hooks.
  - **Large Monorepo Scale:** Automatic **Git Sparse-Checkout** detection (`core.sparseCheckout=true` with Git-driven materialized-cone discovery) and bounded `TransientGraph`.
- **Security-by-Design & Privacy-by-Design (OWASP MCP03/MCP06 & offline once cached):**
  - **Zero-egress default & cryptographic model pinning:** No silent downloads in `search`/`index`; strict `SKELLYCODE_OFFLINE=1` / `HF_HUB_OFFLINE=1`; `.safetensors`-only with streaming SHA-256 verification for the built-in `SkellyEmbed` model (`models prefetch` rejects any other model ID).
  - **Path sandboxing & pre-read sensitive denylist:** Repeatable `--allowed-root` (`SKELLYCODE_ALLOWED_ROOTS`) canonical containment for MCP, `.skellyignore`, symlink containment, and pre-read exclusion of `.env`/`.env.*`, keys/certs (`*.pem`, `*.key`, `*.p12`, `id_rsa*`), `.netrc`, `.npmrc`, and credentials files.
  - **Anti-IDPI & dual-point secret redaction:** Static compile-time MCP tool definitions, Unicode Tags/BiDi/zero-width sanitizer + `<untrusted_repo_data>` Spotlighting framing, and 2-stage SIMD (`aho-corasick`) + Shannon entropy redaction at both ingestion and output.
  - **Least-privilege storage:** Owner-only `0700`/`0600` permissions on caches/DB/WAL/SHM/notes.
- **Zero-touch agent automation:**
  - Persistent MCP servers keep a warm `RepoSessionCache` guarded by a cross-platform debounced native watcher (`notify-debouncer-mini`: Linux `inotify`, macOS `FSEvents`, Windows `ReadDirectoryChangesW`) + SQLite WAL + `config.toml`/annotation fingerprinting (filtering ignored dirs before watching, instant warm queries).
  - Incremental indexing automatically prunes dangling internal edges and heals cross-file imports/calls when files are added, renamed, or deleted.
  - Antigravity lifecycle hooks (`SessionStart` + `PostToolUse` across CLI and IDE file-edit tools) use cross-platform `std::fs::File::lock()`/`try_lock()` on `index.lock`, refresh all open code workspaces (offloading Tier 2+ cold repos `>= 100` files to background), and inject a compact `SessionStart` status cue with exact `project_root` and `[STALE]` note reminders.
  - Transactional `skellycode setup --auto` (or `<harness|all>`) wires MCP configs, `SKILL.md`, and always-on rules across **9 harnesses** (`antigravity`, `codex`, `claude`, `pi`, `vscode`/`copilot`, `cursor`, `windsurf`, `zed`, `continue`) in `~/` without touching any repository.
- **Cross-subsystem concept localization (`bridge`):** Connects distant concepts (e.g. `VehiclePhysics` ↔ `GrassBend.hlsl`) across code, event buses (`emit`/`subscribe`), env keys, and GPU shaders using hub-damped Dijkstra — or surfaces the **nearest shared architectural substrate** when wiring a brand-new feature.
- **17 languages + build systems + IDL contracts + shaders:** Rust, Python, JavaScript, TypeScript, TSX, Bash, C, C++, C#, Go, Java, Ruby, PHP, **Kotlin, Swift, Scala, SQL** + native parsers for `Cargo.toml`, `package.json`, TOML, JSON, YAML, Markdown, `Dockerfile`, HLSL/GLSL/WGSL shaders, **Bazel (`BUILD`/`*.bzl`), CMake, Maven (`pom.xml`), Gradle, Terraform/HCL**, and first-class **IDL bridge contracts** (`.proto`/gRPC, `.thrift`, `.graphql`, OpenAPI YAML/JSON).

## Architecture

```mermaid
flowchart TD
  N0["crates/skellycode-core"]
  N1["crates/skellycode-cli"]
  N2["crates/skellycode-parse"]
  N3["crates/skellycode-graph"]
  N2 --> N0
  N3 --> N0
  N1 --> N3
  N1 --> N2
  N1 --> N0
```

## Repository Layout

| Path | Responsibility |
| :--- | :--- |
| [`crates/skellycode-core`](crates/skellycode-core) | Zero-subprocess Git identity + Git sparse-checkout detection (`GitSparseCheckout`), SQLite WAL+FTS5+Trigram store (schema v7), `ScaleTier` policy enum (`tier1`/`tier2`/`tier3`), tokenizer, 2-stage secret redaction, Unicode IDPI sanitizer + Spotlighting, owner-only `0700`/`0600` FS security helpers, local domain annotations (`~/.local/share/skellycode/`), and pure-Rust static embeddings (`F32`/`F16` safetensors, `vectors.q8` `int8`/binary index, RRF). |
| [`crates/skellycode-parse`](crates/skellycode-parse) | Iterative Tree-sitter polyglot parser (17 languages + build systems + IDL contracts + shaders + Linux OS configs, parser v12), workspace/ESM/JSONC/multi-`go.mod`/IDL resolver with cached resolution context, Git-driven sparse-checkout discovery, `.skellyignore` + symlink containment + pre-read sensitive denylist, and true 2-pass streaming incremental indexer. |
| [`crates/skellycode-graph`](crates/skellycode-graph) | Pure flat-CSR graph engine (zero `petgraph`), PageRank/$k$-core analytics, and hub-damped cross-subsystem `bridge` with production-first anchor resolution. |
| [`crates/skellycode-cli`](crates/skellycode-cli) | Unified CLI, sandboxed stdio MCP server (5 static tools), per-repo `RepoSessionCache` with cross-platform `notify` debounced watcher, `std::fs::File::lock()` lifecycle hooks, transactional 9-harness `setup`/`--auto`/`restore`/`uninstall`, and read-only `doctor`. |
| [`benchmarks/`](benchmarks) | Reproducible Control-vs-Treatment A/B evaluation harness (`ab_harness.py`), 3 declarative suites (`swebench_multilingual`, `featurebench`, `large_repos`), and offline unit tests. |
| [`skills/skellycode/`](skills/skellycode) | Canonical agent workflow skill (`SKILL.md`). |
| [`.github/workflows/ci.yml`](.github/workflows/ci.yml), [`deny.toml`](deny.toml) | Multiplatform CI (`ubuntu`/`macos`/`windows`, Clippy, `cargo-deny`, `cargo-audit`, benchmarks). |

## Quickstart

```bash
# Build from source (only rustc + gcc required; no clang, no g++, no Node.js needed)
cargo build --release -p skellycode-cli

# Wire cleanly into all detected coding harnesses (transactional backup + auto-rollback + --dry-run)
./target/release/skellycode setup --auto --dry-run
./target/release/skellycode setup --auto       # or: antigravity | codex | claude | pi | vscode | cursor | windsurf | zed | continue | all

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

### Opt-in Linux OS Profile (`VfsMode::OsProfile`)

Navigate declarative Linux system & user configuration (systemd units/drop-ins/symlinks, `.desktop`, D-Bus services/policies, `dconf` keyfiles/locks/profiles, `mimeapps.list`, `sysctl`, `udev`, Polkit actions/rules, GSettings schemas, CSS, GNOME extension metadata, and executable shebang scripts) across an explicit multi-root allowlist **without** watching `/etc` or `/usr`, running `sudo`, or falling back to 2 s rescans:

```bash
# 1. Create a user-owned profile (0600, never overwrites) and inspect resolved roots
skellycode profile init os --preset linux-desktop --anchor ~/Dev/OS
skellycode profile check os

# 2. Explicitly index (refresh defaults to manual; optional ttl_secs in [300, 86400])
skellycode index --profile os

# 3. Read-only CLI navigation & diagnostics (never reindexes in manual mode)
skellycode overview --profile os
skellycode search "wayland-sessions" --profile os
skellycode traverse "chan:sys:systemd:system:gdm.service" --direction both --profile os
skellycode doctor --profile os

# 4. Optional runtime-state snapshots (pipe user-exported text; SkellyCode never runs OS commands)
systemctl list-unit-files --no-legend | skellycode profile import-snapshot os --kind systemd-system-units --from -
systemctl --user list-unit-files --no-legend | skellycode profile import-snapshot os --kind systemd-user-units --from -
gnome-extensions list --enabled | skellycode profile import-snapshot os --kind gnome-extensions --from -
rpm -qa --qf '%{NAME}\t%{VERSION}-%{RELEASE}\n' | skellycode profile import-snapshot os --kind packages --from -   # or rpm -qa / dpkg-query -W / flatpak list --app --columns=application
dconf dump /org/gnome/ | skellycode profile import-snapshot os --kind dconf --from -   # keys/paths only; raw values discarded
skellycode profile clear-snapshots os   # or --kind <kind>

# 5. Explicit MCP opt-in (5 static tools unchanged; anchor MUST be inside --allowed-root)
skellycode mcp --allowed-root ~/Dev/OS --profile os
```

- **Hard safety boundaries:** Profiles live outside repos under `~/.config/skellycode/profiles/<name>.toml` (owner-only, `O_NOFOLLOW`, `deny_unknown_fields`). SkellyCode never follows symlinks (records targets lexically via `readlink`), never crosses `st_dev` per root, rejects pseudo/volatile/network/FUSE filesystems, enforces a non-overridable OS credential/browser denylist before opening any file, skips `PermissionDenied` cleanly, and never writes into indexed roots.
- **Not indexed by design:** Live runtime state (`systemctl status`, `journalctl`, `dconf` binary DB, `rpm`), ELF binaries, and `gresource` bundles. **Do not share** profile caches (`~/.cache/skellycode/projects/profile--<name>/`) as they summarize local machine configuration.

### Optional Local Semantic Embeddings (`SkellyEmbed`)

```bash
# Official SkellyEmbed-v1.1-256d (Apache-2.0, 51.4 MiB F16, ES↔EN + code)
# Zero-egress by default: `search`/`index` never download. Once cached, `embeddings = "auto"` enables hybrid RRF on any tier.
skellycode models status
skellycode models prefetch   # online from GitHub Releases (HTTPS, SHA-256 + size verified)
```

## Real Hardware Benchmarks (Intel i5-8250U, 7.5 GiB RAM, Linux NVMe)

Measured on real massive open-source repositories (schema v5, parser v7, streaming 2-pass cold load, compact CSR analytics & bridge, dynamic `inotify` MCP session cache):

| Workload | Measured Time | Peak RSS RAM* |
| :--- | ---: | ---: |
| Cold index — `godotengine/godot` (4,623 files, 73k nodes, Tier 2) | **15.4 s** | **377 MB** |
| Cold index — `kubernetes/kubernetes` (22,522 files, 201k nodes, Tier 3) | **26.1 s** | **646 MB** |
| Cold index — `rust-lang/rust` (41,833 files, 303k nodes, Tier 3) | **28.4 s** | **754 MB** |
| Warm no-op index — 0 files changed (`godot` / `rust`) | **62 ms / 449 ms** | **13.7 MB / 37.3 MB** |
| Incremental 1-file edit + `PostToolUse` hook (`godot` / `k8s` / `rust`) | **0.73 s / 1.47 s / 1.62 s** | **193–334 MB** |
| Persistent MCP warm `skelly_overview` / `skelly_traverse` (`vscode`, `k8s`, `rust`) | **0.5–0.8 ms** | **244–323 MB** |
| Persistent MCP warm `skelly_bridge` (`vscode`, `k8s`, `rust`) | **183–322 ms** | **527–604 MB** |

> *Note:* Linux `Max RSS` includes SQLite's read-only `PRAGMA mmap_size` page cache (up to 256 MB on large DBs); private heap during `rust-lang/rust` cold indexing is ~500 MB (~77 MB on 1-file edits).

## License

Licensed under the [Apache License, Version 2.0](LICENSE).

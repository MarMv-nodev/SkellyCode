mod check;
mod doctor;
mod http_mcp;
mod mcp;
mod ops;
mod setup;

use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum};
use skellycode_core::{
    LocalEmbedder, ModelDownloadOptions, PersistenceMode, base_data_dir, builtin_pinned_models,
    configured_local_model_id, default_local_model_id, default_vault_dir, dir_size_bytes,
    is_offline_mode, models_cache_dir, resolve_local_model_id, vault_init, vault_status,
    vault_sync,
};
use std::{io::Read, path::PathBuf};

#[derive(Debug, Parser)]
#[command(
    name = "skellycode",
    version,
    about = "Adaptive-scale polyglot codebase graph & architectural navigation engine for AI agents"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ModeArg {
    Solo,
    Team,
}

#[derive(Debug, Subcommand)]
enum ModelsAction {
    /// Show cached local embedding models and zero-egress Tier 2 policy.
    Status,
    /// Explicitly download/verify a pinned local CPU embedding model into ~/.cache/skellycode/models/.
    Prefetch {
        /// Model ID defined in SKELLYCODE_MODEL_MANIFEST (or set via SKELLYCODE_MODEL_ID).
        #[arg(long)]
        model: Option<String>,
        /// Optional pre-downloaded local directory (air-gap import with SHA-256 verification).
        #[arg(long)]
        from_dir: Option<PathBuf>,
        /// Optional private mirror base URL (or SKELLYCODE_MODEL_BASE_URL).
        #[arg(long)]
        base_url: Option<String>,
        /// Optional custom CA certificate bundle path (or SKELLYCODE_CA_BUNDLE / SSL_CERT_FILE).
        #[arg(long)]
        ca_bundle: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum SnapshotAction {
    /// Export a compacted, immutable WAL-free SQLite snapshot (`VACUUM INTO`) with SHA-256 digest.
    Export {
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        root: Option<PathBuf>,
    },
    /// Import a CI prebuilt snapshot as read-only base (`ATTACH DATABASE`) beneath the local delta overlay.
    Import {
        file: PathBuf,
        #[arg(long)]
        sha256: Option<String>,
        #[arg(long)]
        root: Option<PathBuf>,
    },
    /// Show whether a CI base snapshot overlay is attached to the current workspace.
    Status {
        #[arg(long)]
        root: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum VaultAction {
    /// Initialize or connect the personal private Git vault (reads SKELLYCODE_VAULT_REPO if omitted).
    Init { remote_url: Option<String> },
    /// Commit local notes, semantically merge remote updates (Lamport clock), and push.
    Sync,
    /// Show read-only status of the personal vault.
    Status,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Incrementally index a repository into the local project-isolated SQLite graph.
    Index {
        #[arg(long)]
        root: Option<PathBuf>,
    },
    /// Overlay compiler-exact SCIP protobuf intelligence (Confidence::ExactScip) onto the graph.
    IngestScip {
        file: PathBuf,
        #[arg(long)]
        root: Option<PathBuf>,
    },
    /// Show an adaptive-scale compact architectural atlas of the project.
    Overview {
        #[arg(long)]
        root: Option<PathBuf>,
        #[arg(long, default_value_t = 30)]
        max_dirs: usize,
        #[arg(long)]
        outlines: bool,
        #[arg(long, default_value_t = 1500)]
        token_budget: usize,
        #[arg(long)]
        json: bool,
    },
    /// Search symbols, files, config channels, and semantic domain notes.
    Search {
        query: String,
        #[arg(long)]
        root: Option<PathBuf>,
        /// Optional multi-repo workspace manifest (`.skellycode/workspace.toml`) for federated search.
        #[arg(long)]
        workspace: Option<PathBuf>,
        #[arg(long)]
        scope: Option<String>,
        #[arg(long)]
        kind: Option<String>,
        #[arg(long, default_value_t = 15)]
        limit: usize,
        #[arg(long, default_value_t = 1500)]
        token_budget: usize,
        #[arg(long)]
        json: bool,
    },
    /// Traverse incoming/outgoing graph edges from an entity with hub damping.
    Traverse {
        entity: String,
        #[arg(long)]
        root: Option<PathBuf>,
        /// Optional multi-repo workspace manifest (`.skellycode/workspace.toml`) for federated traversal.
        #[arg(long)]
        workspace: Option<PathBuf>,
        #[arg(long, default_value = "both")]
        direction: String,
        #[arg(long = "edge-kind")]
        edge_kinds: Vec<String>,
        #[arg(long, default_value_t = 2)]
        max_hops: u32,
        #[arg(long, default_value_t = 30)]
        limit: usize,
        #[arg(long, default_value_t = 1500)]
        token_budget: usize,
        #[arg(long)]
        json: bool,
    },
    /// Find cross-subsystem paths or nearest shared architectural substrates between two concepts.
    Bridge {
        #[arg(long = "from", required = true)]
        from_queries: Vec<String>,
        #[arg(long = "to", required = true)]
        to_queries: Vec<String>,
        #[arg(long)]
        root: Option<PathBuf>,
        /// Optional multi-repo workspace manifest (`.skellycode/workspace.toml`) for cross-repo bridging.
        #[arg(long)]
        workspace: Option<PathBuf>,
        #[arg(long, default_value_t = 5)]
        max_hops: usize,
        #[arg(long, default_value_t = 5)]
        max_paths: usize,
        #[arg(long, default_value_t = 1500)]
        token_budget: usize,
        #[arg(long)]
        json: bool,
    },
    /// Save a hash-anchored semantic domain annotation (auto-redacts secrets and <private>).
    Annotate {
        target_id: String,
        #[arg(long)]
        summary: String,
        #[arg(long = "tag")]
        tags: Vec<String>,
        #[arg(long = "invariant")]
        invariants: Vec<String>,
        #[arg(long)]
        root: Option<PathBuf>,
    },
    /// Switch project persistence between Solo Local (default) and Team Shared (.skellycode/).
    Mode {
        #[arg(value_enum)]
        target: ModeArg,
        #[arg(long)]
        root: Option<PathBuf>,
    },
    /// Manage CI prebuilt snapshots and stacked SQLite local delta overlays.
    Snapshot {
        #[command(subcommand)]
        action: SnapshotAction,
    },
    /// Manage personal multi-machine/remote sync via a private companion Git repo (SkellyCode Vault).
    Vault {
        #[command(subcommand)]
        action: VaultAction,
    },
    /// Inspect or pre-download optional Tier 2 local CPU embedding models.
    Models {
        #[command(subcommand)]
        action: ModelsAction,
    },
    /// Run the stdio MCP server (official rmcp SDK).
    Mcp {
        #[arg(long)]
        root: Option<PathBuf>,
        /// Allowed workspace root directory (repeatable; also reads SKELLYCODE_ALLOWED_ROOTS).
        #[arg(long = "allowed-root")]
        allowed_roots: Vec<PathBuf>,
    },
    /// Run a secure MCP Streamable HTTP server (127.0.0.1 default, Host/Origin 403, ephemeral Bearer / OAuth 2.1 RS).
    Serve {
        #[arg(long, default_value_t = true)]
        http: bool,
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        #[arg(long, default_value_t = 7879)]
        port: u16,
        #[arg(long = "allow-host")]
        allow_hosts: Vec<String>,
        #[arg(long)]
        auth_token: Option<String>,
        #[arg(long)]
        insecure_no_auth: bool,
        #[arg(long)]
        root: Option<PathBuf>,
        /// Allowed workspace root directory (repeatable; mandatory or scoped to --root in HTTP mode).
        #[arg(long = "allowed-root")]
        allowed_roots: Vec<PathBuf>,
        /// Maximum HTTP request body size in bytes (default: 1 MiB).
        #[arg(long, default_value_t = http_mcp::DEFAULT_MAX_BODY_BYTES)]
        max_body_bytes: usize,
        /// Per-principal rate limit in requests per minute (0 disables; default: 120).
        #[arg(long, default_value_t = http_mcp::DEFAULT_RATE_LIMIT_RPM)]
        rate_limit_rpm: u32,
        /// Opt-in structured JSONL audit log path (0600 permissions, zero secrets).
        #[arg(long)]
        audit_log: Option<PathBuf>,
        /// OAuth 2.1 Resource Server canonical resource URI (RFC 8707 audience / RFC 9728 resource).
        #[arg(long)]
        oauth_resource_uri: Option<String>,
        /// OAuth 2.1 trusted Authorization Server issuer URL (repeatable).
        #[arg(long = "oauth-issuer")]
        oauth_issuers: Vec<String>,
        /// Path to local JWKS JSON file for OAuth 2.1 JWT signature verification.
        #[arg(long)]
        oauth_jwks_file: Option<PathBuf>,
        /// Required OAuth 2.1 scope (repeatable).
        #[arg(long = "oauth-required-scope")]
        oauth_required_scopes: Vec<String>,
    },
    /// Silent lifecycle hook handler (reads Antigravity hook JSON on stdin).
    Hook,
    /// Transactionally install/wire SkellyCode for a coding harness (with backup & auto-rollback).
    Setup {
        harness: Option<String>,
        /// Auto-detect installed coding harnesses and wire all of them transactionally.
        #[arg(long)]
        auto: bool,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        binary: Option<String>,
    },
    /// Initialize a repository for SkellyCode (.mcp.json, AGENTS.md, optional .cursor/mcp.json & CODEOWNERS).
    Init {
        #[arg(long)]
        root: Option<PathBuf>,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        with_cursor: bool,
        #[arg(long)]
        with_codeowners: bool,
    },
    /// List or restore a previous transactional setup backup.
    Restore {
        backup_id: Option<String>,
        #[arg(long)]
        list: bool,
    },
    /// Remove SkellyCode entries from a coding harness cleanly.
    Uninstall {
        harness: String,
        #[arg(long)]
        dry_run: bool,
    },
    /// Audit domain annotation drift and broken references scoped to the current git diff (CI-friendly).
    Check {
        #[arg(long)]
        root: Option<PathBuf>,
        /// CI mode: default to HEAD~1..HEAD when --diff is omitted.
        #[arg(long)]
        ci: bool,
        /// Explicit git diff range (e.g. origin/main..HEAD); must not start with '-'.
        #[arg(long)]
        diff: Option<String>,
        /// Exit non-zero if stale notes or broken references are found within scope.
        #[arg(long)]
        strict: bool,
        /// Output structured JSON report.
        #[arg(long)]
        json: bool,
        /// Restrict --strict failure to paths under these prefixes (repeatable).
        #[arg(long = "core-path")]
        core_paths: Vec<String>,
    },
    /// Strictly read-only diagnostics of binary, SQLite WAL, filesystem safety, and harnesses.
    Doctor {
        #[arg(long)]
        root: Option<PathBuf>,
    },
}

fn run_async<F: std::future::Future<Output = Result<()>>>(fut: F) -> Result<()> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(fut)
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Commands::Index { root } => println!("{}", ops::run_index(root.as_deref())?),
        Commands::IngestScip { file, root } => {
            println!("{}", ops::run_ingest_scip(root.as_deref(), &file)?)
        }
        Commands::Overview {
            root,
            max_dirs,
            outlines,
            token_budget,
            json,
        } => {
            print!(
                "{}",
                ops::run_overview(root.as_deref(), max_dirs, outlines, token_budget, json)?
            );
        }
        Commands::Search {
            query,
            root,
            workspace,
            scope,
            kind,
            limit,
            token_budget,
            json,
        } => {
            if let Some(ws_path) = workspace {
                print!(
                    "{}",
                    ops::run_search_federated(
                        &ws_path,
                        &query,
                        scope.as_deref(),
                        kind.as_deref(),
                        limit,
                        token_budget,
                        json
                    )?
                );
            } else {
                print!(
                    "{}",
                    ops::run_search(
                        root.as_deref(),
                        &query,
                        scope.as_deref(),
                        kind.as_deref(),
                        limit,
                        token_budget,
                        json
                    )?
                );
            }
        }
        Commands::Traverse {
            entity,
            root,
            workspace,
            direction,
            edge_kinds,
            max_hops,
            limit,
            token_budget,
            json,
        } => {
            let edges = (!edge_kinds.is_empty()).then_some(edge_kinds.as_slice());
            if let Some(ws_path) = workspace {
                print!(
                    "{}",
                    ops::run_traverse_federated(
                        &ws_path,
                        &entity,
                        &direction,
                        edges,
                        max_hops,
                        limit,
                        token_budget,
                        json
                    )?
                );
            } else {
                print!(
                    "{}",
                    ops::run_traverse(
                        root.as_deref(),
                        &entity,
                        &direction,
                        edges,
                        max_hops,
                        limit,
                        token_budget,
                        json
                    )?
                );
            }
        }
        Commands::Bridge {
            from_queries,
            to_queries,
            root,
            workspace,
            max_hops,
            max_paths,
            token_budget,
            json,
        } => {
            if let Some(ws_path) = workspace {
                print!(
                    "{}",
                    ops::run_bridge_federated(
                        &ws_path,
                        &from_queries,
                        &to_queries,
                        max_hops,
                        max_paths,
                        token_budget,
                        json
                    )?
                );
            } else {
                print!(
                    "{}",
                    ops::run_bridge(
                        root.as_deref(),
                        &from_queries,
                        &to_queries,
                        max_hops,
                        max_paths,
                        token_budget,
                        json
                    )?
                );
            }
        }
        Commands::Annotate {
            target_id,
            summary,
            tags,
            invariants,
            root,
        } => {
            println!(
                "{}",
                ops::run_annotate(root.as_deref(), &target_id, &summary, &tags, &invariants)?
            );
        }
        Commands::Mode { target, root } => {
            let mode = match target {
                ModeArg::Solo => PersistenceMode::Solo,
                ModeArg::Team => PersistenceMode::Team,
            };
            println!("{}", ops::run_mode(root.as_deref(), mode)?);
        }
        Commands::Snapshot { action } => match action {
            SnapshotAction::Export { out, root } => {
                println!("{}", ops::run_snapshot_export(root.as_deref(), &out)?)
            }
            SnapshotAction::Import { file, sha256, root } => println!(
                "{}",
                ops::run_snapshot_import(root.as_deref(), &file, sha256.as_deref())?
            ),
            SnapshotAction::Status { root } => {
                println!("{}", ops::run_snapshot_status(root.as_deref())?)
            }
        },
        Commands::Vault { action } => {
            let vdir = default_vault_dir()?;
            match action {
                VaultAction::Init { remote_url } => {
                    let url = match remote_url {
                        Some(u) => u,
                        None => std::env::var("SKELLYCODE_VAULT_REPO")
                            .map_err(|_| anyhow::anyhow!("provide <remote_url> or set SKELLYCODE_VAULT_REPO environment variable"))?,
                    };
                    println!("{}", vault_init(&vdir, &url)?);
                }
                VaultAction::Sync => println!("{}", vault_sync(&vdir)?),
                VaultAction::Status => {
                    let st = vault_status(&vdir)?;
                    if st.initialized {
                        println!(
                            "VAULT ACTIVE | dir={} | remote={} | projects={} | dirty={}",
                            st.vault_dir.display(),
                            st.remote_url.as_deref().unwrap_or("none"),
                            st.project_count,
                            st.dirty
                        );
                    } else {
                        println!(
                            "VAULT NOT INITIALIZED (optional: run `skellycode vault init <private-git-url>`)"
                        );
                    }
                }
            }
        }
        Commands::Models { action } => match action {
            ModelsAction::Status => {
                let dir = models_cache_dir()?;
                let configured = resolve_local_model_id(None);
                let cached = configured
                    .as_deref()
                    .and_then(|m| LocalEmbedder::load_cached_only(m).ok().flatten())
                    .is_some();
                let model_label = configured
                    .as_deref()
                    .unwrap_or("none (BM25 + FTS5 trigram active; set SKELLYCODE_MODEL_ID + SKELLYCODE_MODEL_MANIFEST to opt in)");
                println!(
                    "MODELS CACHE: {}\npolicy: zero-egress (search/index never download; no default weights bundled)\noffline_mode: {}\nconfigured_model: {}\nbuiltin_pinned_models: {}\nverified_local_cache: {}\ncached_size: {:.1} MB",
                    dir.display(),
                    is_offline_mode(),
                    model_label,
                    builtin_pinned_models().len(),
                    cached,
                    dir_size_bytes(&dir) as f64 / (1024.0 * 1024.0)
                );
            }
            ModelsAction::Prefetch {
                model,
                from_dir,
                base_url,
                ca_bundle,
            } => {
                let target_model = model
                    .or_else(configured_local_model_id)
                    .or_else(default_local_model_id)
                    .ok_or_else(|| anyhow::anyhow!("no model specified and no built-in pinned model available; pass --model <id> or set SKELLYCODE_MODEL_ID"))?;
                println!(
                    "Prefetching and verifying pinned local CPU model '{target_model}' (SHA-256 streaming)..."
                );
                let opts = ModelDownloadOptions {
                    base_url,
                    ca_bundle,
                    from_dir,
                };
                let emb = LocalEmbedder::prefetch(&target_model, &opts)?;
                let dir = models_cache_dir()?;
                println!(
                    "MODEL READY: {} (cache: {}, {:.1} MB)",
                    emb.model_id,
                    dir.display(),
                    dir_size_bytes(&dir) as f64 / (1024.0 * 1024.0)
                );
            }
        },
        Commands::Mcp {
            root,
            mut allowed_roots,
        } => {
            if let Some(env_roots) = std::env::var_os("SKELLYCODE_ALLOWED_ROOTS") {
                allowed_roots.extend(
                    std::env::split_paths(&env_roots).filter(|p| !p.as_os_str().is_empty()),
                );
            }
            run_async(mcp::serve_stdio(root, allowed_roots))?;
        }
        Commands::Serve {
            http,
            host,
            port,
            allow_hosts,
            auth_token,
            insecure_no_auth,
            root,
            mut allowed_roots,
            max_body_bytes,
            rate_limit_rpm,
            audit_log,
            oauth_resource_uri,
            oauth_issuers,
            oauth_jwks_file,
            oauth_required_scopes,
        } => {
            if let Some(env_roots) = std::env::var_os("SKELLYCODE_ALLOWED_ROOTS") {
                allowed_roots.extend(
                    std::env::split_paths(&env_roots).filter(|p| !p.as_os_str().is_empty()),
                );
            }
            if !http {
                run_async(mcp::serve_stdio(root, allowed_roots))?;
            } else {
                let effective = auth_token
                    .or_else(|| std::env::var("SKELLYCODE_TOKEN").ok())
                    .filter(|s| !s.trim().is_empty());
                let oauth =
                    oauth_resource_uri.map(|resource_uri| http_mcp::OAuthResourceServerConfig {
                        resource_uri,
                        authorization_servers: oauth_issuers,
                        jwks_file: oauth_jwks_file,
                        jwks_json: None,
                        required_scopes: oauth_required_scopes,
                    });
                run_async(http_mcp::serve_http_mcp(http_mcp::HttpMcpOptions {
                    host,
                    port,
                    allow_hosts,
                    auth_token: effective,
                    insecure_no_auth,
                    default_root: root,
                    allowed_roots,
                    max_body_bytes,
                    rate_limit_rpm,
                    audit_log,
                    oauth,
                }))?;
            }
        }
        Commands::Hook => {
            let mut buf = String::new();
            let _ = std::io::stdin().take(256 * 1024).read_to_string(&mut buf);
            println!("{}", ops::run_hook_from_stdin(&buf)?);
        }
        Commands::Setup {
            harness,
            auto,
            dry_run,
            binary,
        } => {
            let bin = match binary {
                Some(b) => b,
                None => std::env::current_exe()?.to_string_lossy().into(),
            };
            let backups = base_data_dir()?.join("backups");
            let targets = if auto && harness.is_none() {
                let detected = setup::detect_installed_harnesses()?;
                if detected.is_empty() {
                    println!(
                        "No installed coding harnesses detected in home directory. Specify a harness (`skellycode setup <antigravity|codex|claude|pi|vscode|cursor|windsurf|zed|continue|all>`) or run `skellycode init` inside a repository."
                    );
                    return Ok(());
                }
                detected
            } else if let Some(h) = harness {
                setup::Harness::parse_many(&h)?
            } else {
                anyhow::bail!("provide a <harness>, 'all', or --auto");
            };
            for h in targets {
                println!(
                    "{}",
                    setup::run_setup(&setup::resolve_harness_paths(h)?, &bin, dry_run, &backups)?
                );
            }
        }
        Commands::Init {
            root,
            dry_run,
            with_cursor,
            with_codeowners,
        } => {
            let target = ops::resolve_root(root.as_deref())?;
            print!(
                "{}",
                setup::run_init(&target, dry_run, with_cursor, with_codeowners)?
            );
        }
        Commands::Restore { backup_id, list } => {
            println!("{}", setup::run_restore(backup_id.as_deref(), list)?)
        }
        Commands::Uninstall { harness, dry_run } => {
            for h in setup::Harness::parse_many(&harness)? {
                println!(
                    "{}",
                    setup::run_uninstall(&setup::resolve_harness_paths(h)?, dry_run)?
                );
            }
        }
        Commands::Check {
            root,
            ci,
            diff,
            strict,
            json,
            core_paths,
        } => {
            let opts = check::CheckOptions {
                ci,
                diff,
                strict,
                json,
                core_paths,
            };
            let (out, strict_failed) = check::run_check(root.as_deref(), &opts)?;
            print!("{out}");
            if strict_failed {
                anyhow::bail!(
                    "skellycode check --strict failed: stale domain notes or broken references detected in scope"
                );
            }
        }
        Commands::Doctor { root } => println!("{}", doctor::run_doctor(root.as_deref())?),
    }
    Ok(())
}

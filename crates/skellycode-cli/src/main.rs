mod doctor;
mod mcp;
mod ops;
mod setup;

use anyhow::Result;
use clap::{Parser, Subcommand};
use skellycode_core::{
    LocalEmbedder, ModelDownloadOptions, base_data_dir, builtin_pinned_models,
    configured_local_model_id, default_local_model_id, dir_size_bytes, is_offline_mode,
    models_cache_dir, resolve_local_model_id,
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

#[derive(Debug, Subcommand)]
enum ModelsAction {
    /// Show cached local embedding models and zero-egress policy.
    Status,
    /// Explicitly download/verify a pinned local CPU embedding model into ~/.cache/skellycode/models/.
    Prefetch {
        /// Model ID to prefetch (defaults to built-in SkellyEmbed, or SKELLYCODE_MODEL_ID / SKELLYCODE_MODEL_MANIFEST).
        #[arg(long)]
        model: Option<String>,
        /// Optional pre-downloaded local directory (offline air-gap import with SHA-256 verification).
        #[arg(long)]
        from_dir: Option<PathBuf>,
        /// Optional private mirror base URL (overrides GitHub Releases / Hugging Face; or SKELLYCODE_MODEL_BASE_URL).
        #[arg(long)]
        base_url: Option<String>,
        /// Optional custom CA certificate bundle path (or SKELLYCODE_CA_BUNDLE / SSL_CERT_FILE).
        #[arg(long)]
        ca_bundle: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Incrementally index a repository into the local project-isolated SQLite graph.
    Index {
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
        #[arg(long, default_value_t = 5)]
        max_hops: usize,
        #[arg(long, default_value_t = 5)]
        max_paths: usize,
        #[arg(long, default_value_t = 1500)]
        token_budget: usize,
        #[arg(long)]
        json: bool,
    },
    /// Save a hash-anchored local domain annotation (auto-redacts secrets and <private>).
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
    /// Inspect or pre-download optional local CPU embedding models.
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
            scope,
            kind,
            limit,
            token_budget,
            json,
        } => {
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
        Commands::Traverse {
            entity,
            root,
            direction,
            edge_kinds,
            max_hops,
            limit,
            token_budget,
            json,
        } => {
            let edges = (!edge_kinds.is_empty()).then_some(edge_kinds.as_slice());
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
        Commands::Bridge {
            from_queries,
            to_queries,
            root,
            max_hops,
            max_paths,
            token_budget,
            json,
        } => {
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
                    .unwrap_or("none (BM25 + FTS5 trigram active)");
                println!(
                    "MODELS CACHE: {}\npolicy: zero-egress (search/index never download; auto activates on any tier once cached locally)\noffline_mode: {}\nconfigured_model: {}\nbuiltin_pinned_models: {}\nverified_local_cache: {}\ncached_size: {:.1} MB",
                    dir.display(),
                    is_offline_mode(),
                    model_label,
                    builtin_pinned_models().len(),
                    cached,
                    dir_size_bytes(&dir) as f64 / (1024.0 * 1024.0)
                );
                if !cached {
                    println!(
                        "install: skellycode models prefetch   (or offline: skellycode models prefetch --from-dir <dir>)"
                    );
                }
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
                        "No installed coding harnesses detected in home directory. Specify a harness (`skellycode setup <antigravity|codex|claude|pi|vscode|cursor|windsurf|zed|continue|all>`)."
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
        Commands::Doctor { root } => println!("{}", doctor::run_doctor(root.as_deref())?),
    }
    Ok(())
}

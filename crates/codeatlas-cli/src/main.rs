mod doctor;
mod http_mcp;
mod mcp;
mod ops;
mod setup;

use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum};
use codeatlas_core::{
    DEFAULT_LOCAL_MODEL, LocalEmbedder, PersistenceMode, base_data_dir, default_vault_dir,
    dir_size_bytes, models_cache_dir, vault_init, vault_status, vault_sync,
};
use std::io::Read;
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(
    name = "codeatlas",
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
    /// Show cached local embedding models and active lazy Tier 2 policy.
    Status,
    /// Pre-download the local CPU embedding model into ~/.cache/codeatlas/models/ for offline use.
    Prefetch {
        #[arg(long, default_value = DEFAULT_LOCAL_MODEL)]
        model: String,
    },
}

#[derive(Debug, Subcommand)]
enum VaultAction {
    /// Initialize or connect the personal private Git vault (reads CODEATLAS_VAULT_REPO if omitted).
    Init {
        /// Private Git repository URL (SSH or HTTPS; use CODEATLAS_VAULT_TOKEN for ephemeral sandboxes)
        remote_url: Option<String>,
    },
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
    /// Generate an on-demand visual map (HTML viewer, vertical Mermaid, compact tree, or local --serve).
    View {
        #[arg(long)]
        root: Option<PathBuf>,
        /// Output format: html, mermaid, compact
        #[arg(long, default_value = "html")]
        format: String,
        /// Optional output file path (defaults to local cache view.html for html)
        #[arg(long)]
        out: Option<PathBuf>,
        /// Serve the interactive mobile-touch HTML viewer on 127.0.0.1:<port>
        #[arg(long)]
        serve: bool,
        /// Localhost port for --serve (0 picks a free port, default 7878)
        #[arg(long, default_value_t = 7878)]
        port: u16,
        /// Maximum files included in HTML graph payload
        #[arg(long, default_value_t = 600)]
        max_files: usize,
        /// Maximum subsystem nodes for Mermaid/compact output (capped at 25 for Mermaid)
        #[arg(long, default_value_t = 20)]
        max_nodes: usize,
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
    /// Switch project persistence between Solo Local (default) and Team Shared (.codeatlas/).
    Mode {
        #[arg(value_enum)]
        target: ModeArg,
        #[arg(long)]
        root: Option<PathBuf>,
    },
    /// Manage personal multi-machine/remote sync via a private companion Git repo (CodeAtlas Vault).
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
    },
    /// Run a secure MCP Streamable HTTP server (127.0.0.1 default, Origin & Bearer auth guardrails).
    Serve {
        /// Enable MCP Streamable HTTP transport at /mcp
        #[arg(long, default_value_t = true)]
        http: bool,
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        #[arg(long, default_value_t = 7879)]
        port: u16,
        /// Additional trusted Host/Origin hostnames (e.g. mybox.tailnet.ts.net)
        #[arg(long = "allow-host")]
        allow_hosts: Vec<String>,
        /// Optional Bearer token (also reads CODEATLAS_TOKEN; required for non-loopback binds)
        #[arg(long)]
        auth_token: Option<String>,
        /// Explicitly allow non-loopback binding without Bearer auth (not recommended)
        #[arg(long)]
        insecure_no_auth: bool,
        #[arg(long)]
        root: Option<PathBuf>,
    },
    /// Silent lifecycle hook handler (reads Antigravity hook JSON on stdin).
    Hook,
    /// Transactionally install/wire CodeAtlas for a coding harness (with backup & auto-rollback).
    Setup {
        /// Target harness: antigravity, codex, claude, pi
        harness: String,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        binary: Option<String>,
    },
    /// List or restore a previous transactional setup backup.
    Restore {
        /// Backup ID or "latest"
        backup_id: Option<String>,
        #[arg(long)]
        list: bool,
    },
    /// Remove CodeAtlas entries from a coding harness cleanly.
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

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Index { root } => {
            println!("{}", ops::run_index(root.as_deref())?);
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
            let edges_opt = if edge_kinds.is_empty() {
                None
            } else {
                Some(edge_kinds.as_slice())
            };
            print!(
                "{}",
                ops::run_traverse(
                    root.as_deref(),
                    &entity,
                    &direction,
                    edges_opt,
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
        Commands::View {
            root,
            format,
            out,
            serve,
            port,
            max_files,
            max_nodes,
        } => {
            if serve {
                ops::serve_view_http(root.as_deref(), port, max_files).await?;
            } else {
                println!(
                    "{}",
                    ops::run_view(root.as_deref(), &format, out.as_deref(), max_files, max_nodes)?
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
        Commands::Vault { action } => {
            let vault_dir = default_vault_dir()?;
            match action {
                VaultAction::Init { remote_url } => {
                    let url = match remote_url {
                        Some(u) => u,
                        None => std::env::var("CODEATLAS_VAULT_REPO").map_err(|_| {
                            anyhow::anyhow!(
                                "provide <remote_url> or set CODEATLAS_VAULT_REPO environment variable"
                            )
                        })?,
                    };
                    println!("{}", vault_init(&vault_dir, &url)?);
                }
                VaultAction::Sync => {
                    println!("{}", vault_sync(&vault_dir)?);
                }
                VaultAction::Status => {
                    let st = vault_status(&vault_dir)?;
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
                            "VAULT NOT INITIALIZED (optional: run `codeatlas vault init <private-git-url>`)"
                        );
                    }
                }
            }
        }
        Commands::Models { action } => match action {
            ModelsAction::Status => {
                let dir = models_cache_dir()?;
                let bytes = dir_size_bytes(&dir);
                println!(
                    "MODELS CACHE: {}\npolicy: auto (Tier 0/1 = 0 MB downloaded; Tier 2 > 5,000 files = lazy download)\ndefault_model: {}\ncached_size: {:.1} MB",
                    dir.display(),
                    DEFAULT_LOCAL_MODEL,
                    bytes as f64 / (1024.0 * 1024.0)
                );
            }
            ModelsAction::Prefetch { model } => {
                println!("Downloading/verifying local CPU model '{model}'...");
                let embedder = LocalEmbedder::load_or_download(&model)?;
                let dir = models_cache_dir()?;
                let bytes = dir_size_bytes(&dir);
                println!(
                    "MODEL READY: {} (cache: {}, {:.1} MB)",
                    embedder.model_id,
                    dir.display(),
                    bytes as f64 / (1024.0 * 1024.0)
                );
            }
        },
        Commands::Mcp { root } => {
            mcp::serve_stdio(root).await?;
        }
        Commands::Serve {
            http,
            host,
            port,
            allow_hosts,
            auth_token,
            insecure_no_auth,
            root,
        } => {
            if !http {
                mcp::serve_stdio(root).await?;
            } else {
                let effective_token = auth_token
                    .or_else(|| std::env::var("CODEATLAS_TOKEN").ok())
                    .filter(|s| !s.trim().is_empty());
                http_mcp::serve_http_mcp(http_mcp::HttpMcpOptions {
                    host,
                    port,
                    allow_hosts,
                    auth_token: effective_token,
                    insecure_no_auth,
                    default_root: root,
                })
                .await?;
            }
        }
        Commands::Hook => {
            let mut buf = String::new();
            let _ = std::io::stdin().read_to_string(&mut buf);
            println!("{}", ops::run_hook_from_stdin(&buf)?);
        }
        Commands::Setup {
            harness,
            dry_run,
            binary,
        } => {
            let harnesses = setup::Harness::parse_many(&harness)?;
            let bin = match binary {
                Some(b) => b,
                None => std::env::current_exe()?
                    .to_string_lossy()
                    .to_string(),
            };
            let backups_root = base_data_dir()?.join("backups");
            for h in harnesses {
                let paths = setup::resolve_harness_paths(h)?;
                println!("{}", setup::run_setup(&paths, &bin, dry_run, &backups_root)?);
            }
        }
        Commands::Restore { backup_id, list } => {
            println!("{}", setup::run_restore(backup_id.as_deref(), list)?);
        }
        Commands::Uninstall { harness, dry_run } => {
            let harnesses = setup::Harness::parse_many(&harness)?;
            for h in harnesses {
                let paths = setup::resolve_harness_paths(h)?;
                println!("{}", setup::run_uninstall(&paths, dry_run)?);
            }
        }
        Commands::Doctor { root } => {
            println!("{}", doctor::run_doctor(root.as_deref())?);
        }
    }

    Ok(())
}

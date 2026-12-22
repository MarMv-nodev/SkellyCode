mod doctor;
mod mcp;
mod ops;
mod setup;

use anyhow::Result;
use clap::{Parser, Subcommand};
use skellycode_core::{
    LocalEmbedder, base_data_dir, builtin_pinned_models, configured_local_model_id,
    default_local_model_id, dir_size_bytes, is_offline_mode, list_profiles, load_profile,
    models_cache_dir, preset_linux_desktop_toml, resolve_local_model_id, save_preset_profile,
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
    /// Explicitly download/verify the pinned built-in local CPU embedding model into ~/.cache/skellycode/models/.
    Prefetch,
}

#[derive(Debug, Subcommand)]
enum ProfileAction {
    /// Create a user-owned OS profile TOML from a preset (0600, never overwrites).
    Init {
        name: String,
        #[arg(long, default_value = "linux-desktop")]
        preset: String,
        #[arg(long)]
        anchor: Option<String>,
        /// Print the template to stdout instead of writing to disk.
        #[arg(long)]
        print: bool,
    },
    /// List configured OS profile names.
    List,
    /// Validate an OS profile and display effective roots (strictly read-only).
    Check { name: String },
    /// Import a user-exported runtime state snapshot (stdin `-` or regular non-symlink file; zero OS commands executed).
    ImportSnapshot {
        name: String,
        #[arg(long)]
        kind: String,
        #[arg(long)]
        from: String,
    },
    /// Remove one or all imported runtime state snapshots from an OS profile cache and refresh its graph.
    ClearSnapshots {
        name: String,
        #[arg(long)]
        kind: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Incrementally index a repository (or a declared Linux OS profile) into the local SQLite graph.
    Index {
        #[arg(long, conflicts_with = "profile")]
        root: Option<PathBuf>,
        #[arg(long, conflicts_with = "root")]
        profile: Option<String>,
    },
    /// Show an adaptive-scale compact architectural atlas of the project or OS profile.
    Overview {
        #[arg(long, conflicts_with = "profile")]
        root: Option<PathBuf>,
        #[arg(long, conflicts_with = "root")]
        profile: Option<String>,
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
        #[arg(long, conflicts_with = "profile")]
        root: Option<PathBuf>,
        #[arg(long, conflicts_with = "root")]
        profile: Option<String>,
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
        #[arg(long, conflicts_with = "profile")]
        root: Option<PathBuf>,
        #[arg(long, conflicts_with = "root")]
        profile: Option<String>,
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
        #[arg(long, conflicts_with = "profile")]
        root: Option<PathBuf>,
        #[arg(long, conflicts_with = "root")]
        profile: Option<String>,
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
        #[arg(long, conflicts_with = "profile")]
        root: Option<PathBuf>,
        #[arg(long, conflicts_with = "root")]
        profile: Option<String>,
    },
    /// Manage declarative Linux OS configuration profiles (opt-in, read-only indexing).
    Profile {
        #[command(subcommand)]
        action: ProfileAction,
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
        /// Opt-in OS profile to expose when project_root matches its anchor (repeatable; never read from env).
        #[arg(long = "profile")]
        profiles: Vec<String>,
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
    /// Strictly read-only diagnostics of binary, SQLite WAL, filesystem safety, OS profiles, and harnesses.
    Doctor {
        #[arg(long, conflicts_with = "profile")]
        root: Option<PathBuf>,
        #[arg(long, conflicts_with = "root")]
        profile: Option<String>,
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
        Commands::Index { root, profile } => {
            if let Some(name) = profile {
                println!("{}", ops::run_index_profile(&name)?);
            } else {
                println!("{}", ops::run_index(root.as_deref())?);
            }
        }
        Commands::Overview {
            root,
            profile,
            max_dirs,
            outlines,
            token_budget,
            json,
        } => {
            let out = if let Some(name) = profile {
                ops::run_overview_profile(&name, max_dirs, outlines, token_budget, json)?
            } else {
                ops::run_overview(root.as_deref(), max_dirs, outlines, token_budget, json)?
            };
            print!("{out}");
        }
        Commands::Search {
            query,
            root,
            profile,
            scope,
            kind,
            limit,
            token_budget,
            json,
        } => {
            let out = if let Some(name) = profile {
                ops::run_search_profile(
                    &name,
                    &query,
                    scope.as_deref(),
                    kind.as_deref(),
                    limit,
                    token_budget,
                    json,
                )?
            } else {
                ops::run_search(
                    root.as_deref(),
                    &query,
                    scope.as_deref(),
                    kind.as_deref(),
                    limit,
                    token_budget,
                    json,
                )?
            };
            print!("{out}");
        }
        Commands::Traverse {
            entity,
            root,
            profile,
            direction,
            edge_kinds,
            max_hops,
            limit,
            token_budget,
            json,
        } => {
            let edges = (!edge_kinds.is_empty()).then_some(edge_kinds.as_slice());
            let out = if let Some(name) = profile {
                ops::run_traverse_profile(
                    &name,
                    &entity,
                    &direction,
                    edges,
                    max_hops,
                    limit,
                    token_budget,
                    json,
                )?
            } else {
                ops::run_traverse(
                    root.as_deref(),
                    &entity,
                    &direction,
                    edges,
                    max_hops,
                    limit,
                    token_budget,
                    json,
                )?
            };
            print!("{out}");
        }
        Commands::Bridge {
            from_queries,
            to_queries,
            root,
            profile,
            max_hops,
            max_paths,
            token_budget,
            json,
        } => {
            let out = if let Some(name) = profile {
                ops::run_bridge_profile(
                    &name,
                    &from_queries,
                    &to_queries,
                    max_hops,
                    max_paths,
                    token_budget,
                    json,
                )?
            } else {
                ops::run_bridge(
                    root.as_deref(),
                    &from_queries,
                    &to_queries,
                    max_hops,
                    max_paths,
                    token_budget,
                    json,
                )?
            };
            print!("{out}");
        }
        Commands::Annotate {
            target_id,
            summary,
            tags,
            invariants,
            root,
            profile,
        } => {
            let out = if let Some(name) = profile {
                ops::run_annotate_profile(&name, &target_id, &summary, &tags, &invariants)?
            } else {
                ops::run_annotate(root.as_deref(), &target_id, &summary, &tags, &invariants)?
            };
            println!("{out}");
        }
        Commands::Profile { action } => match action {
            ProfileAction::Init {
                name,
                preset,
                anchor,
                print,
            } => {
                if print {
                    skellycode_core::validate_profile_name(&name)?;
                    if preset != "linux-desktop" {
                        anyhow::bail!(
                            "unknown OS profile preset '{preset}' (supported: linux-desktop)"
                        );
                    }
                    print!("{}", preset_linux_desktop_toml(anchor.as_deref()));
                } else {
                    let path = save_preset_profile(&name, &preset, anchor.as_deref())?;
                    println!(
                        "CREATED profile '{name}' (0600, preset={preset}): {}\nnext: skellycode profile check {name} && skellycode index --profile {name}",
                        path.display()
                    );
                }
            }
            ProfileAction::List => {
                let names = list_profiles()?;
                if names.is_empty() {
                    println!("No OS profiles found.");
                } else {
                    for n in names {
                        println!("{n}");
                    }
                }
            }
            ProfileAction::Check { name } => {
                let p = load_profile(&name)?;
                let mode = match p.profile.refresh.mode {
                    skellycode_core::RefreshPolicyMode::Manual => "manual".to_string(),
                    skellycode_core::RefreshPolicyMode::Ttl => {
                        format!("ttl:{}s", p.profile.refresh.ttl_secs.unwrap_or(3600))
                    }
                };
                println!(
                    "PROFILE '{}' OK (v{}, refresh={mode}, fingerprint={})",
                    p.name,
                    p.profile.version,
                    &p.fingerprint[..16]
                );
                if let Some(ref a) = p.anchor {
                    println!("anchor: {}", a.display());
                }
                for r in &p.roots {
                    let tag = if r.is_anchor { " [anchor]" } else { "" };
                    println!(
                        "  root: {} (fs={}, dev={}{tag})",
                        r.canon_path.display(),
                        r.fs_type,
                        r.dev
                    );
                }
                for w in &p.warnings {
                    println!("  warn: {w}");
                }
            }
            ProfileAction::ImportSnapshot { name, kind, from } => {
                println!("{}", ops::run_import_snapshot_profile(&name, &kind, &from)?);
            }
            ProfileAction::ClearSnapshots { name, kind } => {
                println!(
                    "{}",
                    ops::run_clear_snapshots_profile(&name, kind.as_deref())?
                );
            }
        },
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
                    if configured.is_none() || configured == default_local_model_id() {
                        println!("install: skellycode models prefetch");
                    } else if let Some(ref m) = configured {
                        println!(
                            "install: place tokenizer.json + model.safetensors for custom model '{m}' in local model cache"
                        );
                    }
                }
            }
            ModelsAction::Prefetch => {
                let target_model = configured_local_model_id()
                    .or_else(default_local_model_id)
                    .ok_or_else(|| {
                        anyhow::anyhow!("no built-in pinned model available to prefetch")
                    })?;
                println!(
                    "Prefetching and verifying pinned local CPU model '{target_model}' (SHA-256 streaming)..."
                );
                let emb = LocalEmbedder::prefetch(&target_model)?;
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
            profiles,
        } => {
            if let Some(env_roots) = std::env::var_os("SKELLYCODE_ALLOWED_ROOTS") {
                allowed_roots.extend(
                    std::env::split_paths(&env_roots).filter(|p| !p.as_os_str().is_empty()),
                );
            }
            run_async(mcp::serve_stdio_with_profiles(
                root,
                allowed_roots,
                profiles,
            ))?;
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
        Commands::Doctor { root, profile } => {
            println!(
                "{}",
                doctor::run_doctor_with_profile(root.as_deref(), profile.as_deref())?
            )
        }
    }
    Ok(())
}

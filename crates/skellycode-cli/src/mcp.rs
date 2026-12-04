use crate::ops::{self, RepoSessionCache};
use anyhow::Result;
use rmcp::{
    ErrorData as McpError, ServerHandler, ServiceExt,
    handler::server::wrapper::Parameters,
    model::{CallToolResult, ContentBlock, Implementation, ServerCapabilities, ServerConfig},
    schemars, tool, tool_handler, tool_router,
    transport::stdio,
};
use serde::Deserialize;
use std::{path::{Path, PathBuf}, sync::Arc};

#[derive(Clone)]
pub struct SkellyCodeMcp {
    default_root: Option<PathBuf>,
    cache: Arc<RepoSessionCache>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct OverviewArgs {
    /// Absolute path to the active workspace/repository root (always pass this when calling via plugin MCP).
    pub project_root: Option<String>,
    /// Maximum directories to list (default: 30).
    pub max_dirs: Option<usize>,
    /// Include per-file symbol outlines (enabled automatically on small repos).
    pub outlines: Option<bool>,
    /// Maximum approximate token budget for the compact response (default: 1500).
    pub token_budget: Option<usize>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct SearchArgs {
    /// Search query (concept, symbol name, filename, or annotated domain tag).
    pub query: String,
    /// Absolute path to the active workspace/repository root (always pass this when calling via plugin MCP).
    pub project_root: Option<String>,
    /// Optional path prefix scope (e.g. "crates/skellycode-core").
    pub scope: Option<String>,
    /// Optional node kind filter: file, type, callable, data_channel, directory.
    pub kind: Option<String>,
    /// Maximum hits (default: 15).
    pub limit: Option<usize>,
    /// Maximum approximate token budget (default: 1500).
    pub token_budget: Option<usize>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct TraverseArgs {
    /// Target node ID, file path, or symbol name to traverse from.
    pub entity: String,
    /// Absolute path to the active workspace/repository root (always pass this when calling via plugin MCP).
    pub project_root: Option<String>,
    /// Direction: "both", "in" (callers/importers), or "out" (callees/imports).
    pub direction: Option<String>,
    /// Optional edge kind filters: contains, imports, calls, implements, configures.
    pub edge_kinds: Option<Vec<String>>,
    /// Hop depth 1..=4 (default: 2).
    pub max_hops: Option<u32>,
    /// Maximum edges to display (default: 30).
    pub limit: Option<usize>,
    /// Maximum approximate token budget (default: 1500).
    pub token_budget: Option<usize>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct BridgeArgs {
    /// Concept/symbol/module queries for Anchor A (e.g. ["vehicle velocity", "player speed"]).
    pub from_queries: Vec<String>,
    /// Concept/symbol/module queries for Anchor B (e.g. ["grass movement", "foliage bend"]).
    pub to_queries: Vec<String>,
    /// Absolute path to the active workspace/repository root (always pass this when calling via plugin MCP).
    pub project_root: Option<String>,
    /// Maximum hop depth 1..=8 (default: 5).
    pub max_hops: Option<usize>,
    /// Maximum paths to return (default: 5).
    pub max_paths: Option<usize>,
    /// Maximum approximate token budget (default: 1500).
    pub token_budget: Option<usize>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct ViewArgs {
    /// Output format: "html" (self-contained offline viewer), "mermaid" (vertical flowchart TD), or "compact".
    pub format: Option<String>,
    /// Optional explicit output file path (defaults to local cache view.html for html, inline for mermaid/compact).
    pub output_path: Option<String>,
    /// Absolute path to the active workspace/repository root (always pass this when calling via plugin MCP).
    pub project_root: Option<String>,
    /// Max files included in HTML payload (default: 600).
    pub max_files: Option<usize>,
    /// Max subsystem nodes in Mermaid output (capped at 25, default: 20).
    pub max_nodes: Option<usize>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct AnnotateArgs {
    /// Target node ID, directory ("dir:crates/foo"), or file path.
    pub target_id: String,
    /// Concise architectural summary (1-3 sentences; secrets and <private> blocks are auto-redacted).
    pub summary: String,
    /// Domain keywords/aliases (e.g., ["foliage", "pasto", "wind"]).
    pub tags: Option<Vec<String>>,
    /// Optional invariants or contracts to remember.
    pub invariants: Option<Vec<String>>,
    /// Absolute path to the active workspace/repository root (always pass this when calling via plugin MCP).
    pub project_root: Option<String>,
}

fn tool_ok(res: Result<String>) -> Result<CallToolResult, McpError> {
    let text = res.map_err(|e| McpError::internal_error(e.to_string(), None))?;
    Ok(CallToolResult::success(vec![ContentBlock::text(text)]))
}

fn is_plugin_install_dir(dir: &Path) -> bool {
    let has_plugin_files = dir.join("plugin.json").is_file() && dir.join("mcp_config.json").is_file();
    let in_plugins_root = dir.to_string_lossy().replace('\\', "/").contains("/plugins/skellycode");
    has_plugin_files && (in_plugins_root || !dir.join(".git").exists())
}

fn resolve_mcp_root(arg_root: Option<&str>, default_root: Option<&Path>, cwd: Option<&Path>) -> Result<Option<PathBuf>, McpError> {
    if let Some(r) = arg_root.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(Some(PathBuf::from(r)));
    }
    if let Some(d) = default_root {
        return Ok(Some(d.to_path_buf()));
    }
    if let Some(c) = cwd
        && is_plugin_install_dir(c)
    {
        return Err(McpError::invalid_params(
            format!(
                "project_root is required: this MCP server's working directory is the SkellyCode plugin folder ({}), not your workspace. Pass project_root set to the active repository path.",
                c.display()
            ),
            None,
        ));
    }
    Ok(None)
}

impl SkellyCodeMcp {
    pub fn new(default_root: Option<PathBuf>) -> Self {
        Self { default_root, cache: Arc::new(RepoSessionCache::default()) }
    }

    fn effective_root(&self, arg_root: Option<&str>) -> Result<Option<PathBuf>, McpError> {
        let cwd = std::env::current_dir().ok();
        resolve_mcp_root(arg_root, self.default_root.as_deref(), cwd.as_deref())
    }
}

#[tool_router]
impl SkellyCodeMcp {
    #[tool(name = "skelly_overview", description = "Get a compact architectural atlas of the project (scale tier, languages, directory/module tree, and semantic annotations). Always pass project_root set to the active workspace path.")]
    pub async fn skelly_overview(&self, Parameters(a): Parameters<OverviewArgs>) -> Result<CallToolResult, McpError> {
        let root = self.effective_root(a.project_root.as_deref())?;
        tool_ok(self.cache.overview_cached(root.as_deref(), a.max_dirs.unwrap_or(30), a.outlines.unwrap_or(false), a.token_budget.unwrap_or(1500), false))
    }

    #[tool(name = "skelly_search", description = "Search code symbols, files, config channels, and agent domain notes using code-aware camelCase/snake_case BM25 within a strict token budget. Always pass project_root.")]
    pub async fn skelly_search(&self, Parameters(a): Parameters<SearchArgs>) -> Result<CallToolResult, McpError> {
        let root = self.effective_root(a.project_root.as_deref())?;
        tool_ok(self.cache.with_repo(root.as_deref(), |_, p, s| {
            ops::search_on(p, s, &a.query, a.scope.as_deref(), a.kind.as_deref(), a.limit.unwrap_or(15), a.token_budget.unwrap_or(1500), false)
        }))
    }

    #[tool(name = "skelly_traverse", description = "Traverse callers, callees, imports, or config edges from any file, directory, or symbol with bounded hops, hub damping, and epistemic confidence markers. Always pass project_root.")]
    pub async fn skelly_traverse(&self, Parameters(a): Parameters<TraverseArgs>) -> Result<CallToolResult, McpError> {
        let root = self.effective_root(a.project_root.as_deref())?;
        tool_ok(self.cache.with_repo(root.as_deref(), |_, _, s| {
            ops::traverse_on(s, &a.entity, a.direction.as_deref().unwrap_or("both"), a.edge_kinds.as_deref(), a.max_hops.unwrap_or(2), a.limit.unwrap_or(30), a.token_budget.unwrap_or(1500), false)
        }))
    }

    #[tool(name = "skelly_bridge", description = "Locate direct hub-damped paths between two distinct domain concepts/subsystems (e.g. vehicle velocity <-> grass movement), or return the nearest shared architectural substrate when no direct link exists yet. Always pass project_root.")]
    pub async fn skelly_bridge(&self, Parameters(a): Parameters<BridgeArgs>) -> Result<CallToolResult, McpError> {
        let root = self.effective_root(a.project_root.as_deref())?;
        tool_ok(self.cache.bridge_cached(root.as_deref(), &a.from_queries, &a.to_queries, a.max_hops.unwrap_or(5), a.max_paths.unwrap_or(5), a.token_budget.unwrap_or(1500), false))
    }

    #[tool(name = "skelly_view", description = "On-demand visualization ONLY when requested by the user: generates a self-contained offline mobile-touch interactive HTML viewer, a compact vertical Mermaid flowchart TD (<=25 nodes), or a narrow ASCII tree. Always pass project_root.")]
    pub async fn skelly_view(&self, Parameters(a): Parameters<ViewArgs>) -> Result<CallToolResult, McpError> {
        let root = self.effective_root(a.project_root.as_deref())?;
        let out = a.output_path.map(PathBuf::from);
        tool_ok(self.cache.with_repo(root.as_deref(), |id, p, s| {
            ops::view_on(id, p, s, a.format.as_deref().unwrap_or("html"), out.as_deref(), a.max_files.unwrap_or(600), a.max_nodes.unwrap_or(20))
        }))
    }

    #[tool(name = "skelly_annotate", description = "Save or update a concise semantic summary and domain tags for a directory, file, or symbol. Anchored to content hash for automatic stale detection; redacts <private> blocks and secrets. Always pass project_root.")]
    pub async fn skelly_annotate(&self, Parameters(a): Parameters<AnnotateArgs>) -> Result<CallToolResult, McpError> {
        let root = self.effective_root(a.project_root.as_deref())?;
        let (tags, invs) = (a.tags.unwrap_or_default(), a.invariants.unwrap_or_default());
        tool_ok(self.cache.annotate_cached(root.as_deref(), &a.target_id, &a.summary, &tags, &invs))
    }
}

#[tool_handler]
impl ServerHandler for SkellyCodeMcp {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new("skellycode", env!("CARGO_PKG_VERSION")))
            .with_instructions("SkellyCode: adaptive-scale polyglot codebase graph & architectural map. Always pass project_root set to the active workspace directory. Start with skelly_overview, locate concepts with skelly_search, inspect dependencies with skelly_traverse, connect distant subsystems with skelly_bridge, keep architectural/[STALE] domain notes current with skelly_annotate, and call skelly_view only when the user asks to visualize the map.")
    }
}

pub async fn serve_stdio(default_root: Option<PathBuf>) -> Result<()> {
    SkellyCodeMcp::new(default_root).serve(stdio()).await?.waiting().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn rejects_implicit_plugin_dir_when_project_root_omitted() {
        let tmp = tempfile::tempdir().unwrap();
        let plugin_dir = tmp.path().join("plugins/skellycode");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(plugin_dir.join("plugin.json"), "{\"name\":\"skellycode\"}\n").unwrap();
        fs::write(plugin_dir.join("mcp_config.json"), "{}\n").unwrap();

        let err = resolve_mcp_root(None, None, Some(&plugin_dir)).unwrap_err();
        assert!(err.message.contains("project_root is required"));

        let ok = resolve_mcp_root(Some("/tmp/my-repo"), None, Some(&plugin_dir)).unwrap();
        assert_eq!(ok, Some(PathBuf::from("/tmp/my-repo")));
    }
}

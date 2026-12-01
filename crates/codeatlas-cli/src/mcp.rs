use crate::ops;
use anyhow::Result;
use rmcp::{
    ErrorData as McpError, ServerHandler, ServiceExt,
    handler::server::wrapper::Parameters,
    model::{CallToolResult, ContentBlock, Implementation, ServerCapabilities, ServerConfig},
    schemars, tool, tool_handler, tool_router,
    transport::stdio,
};
use serde::Deserialize;
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct CodeAtlasMcp {
    default_root: Option<PathBuf>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct OverviewArgs {
    /// Optional project directory path (defaults to current workspace root).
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
    /// Optional project directory path.
    pub project_root: Option<String>,
    /// Optional path prefix scope (e.g. "crates/codeatlas-core").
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
    /// Optional project directory path.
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
    /// Optional project directory path.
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
    /// Optional project directory path.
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
    /// Optional project directory path.
    pub project_root: Option<String>,
}

impl CodeAtlasMcp {
    pub fn new(default_root: Option<PathBuf>) -> Self {
        Self { default_root }
    }

    fn effective_root(&self, arg_root: Option<&str>) -> Option<PathBuf> {
        arg_root
            .map(PathBuf::from)
            .or_else(|| self.default_root.clone())
    }
}

#[tool_router]
impl CodeAtlasMcp {
    /// Get an adaptive-scale architectural overview of the project (auto-refreshes incrementally).
    #[tool(
        name = "map_overview",
        description = "Get a compact architectural atlas of the project (scale tier, languages, directory/module tree, and semantic annotations). Auto-refreshes changed files incrementally."
    )]
    pub async fn map_overview(
        &self,
        Parameters(args): Parameters<OverviewArgs>,
    ) -> Result<CallToolResult, McpError> {
        let root = self.effective_root(args.project_root.as_deref());
        let text = ops::run_overview(
            root.as_deref(),
            args.max_dirs.unwrap_or(30),
            args.outlines.unwrap_or(false),
            args.token_budget.unwrap_or(1500),
            false,
        )
        .map_err(|e| McpError::internal_error(e.to_string(), None))?;
        Ok(CallToolResult::success(vec![ContentBlock::text(text)]))
    }

    /// Search symbols, files, configs, and semantic domain notes using code-aware BM25.
    #[tool(
        name = "map_search",
        description = "Search code symbols, files, config channels, and agent domain notes using code-aware camelCase/snake_case BM25 within a strict token budget."
    )]
    pub async fn map_search(
        &self,
        Parameters(args): Parameters<SearchArgs>,
    ) -> Result<CallToolResult, McpError> {
        let root = self.effective_root(args.project_root.as_deref());
        let text = ops::run_search(
            root.as_deref(),
            &args.query,
            args.scope.as_deref(),
            args.kind.as_deref(),
            args.limit.unwrap_or(15),
            args.token_budget.unwrap_or(1500),
            false,
        )
        .map_err(|e| McpError::internal_error(e.to_string(), None))?;
        Ok(CallToolResult::success(vec![ContentBlock::text(text)]))
    }

    /// Traverse incoming/outgoing graph relationships (imports, calls, implements, configures).
    #[tool(
        name = "map_traverse",
        description = "Traverse callers, callees, imports, or config edges from any file, directory, or symbol with bounded hops, hub damping, and epistemic confidence markers."
    )]
    pub async fn map_traverse(
        &self,
        Parameters(args): Parameters<TraverseArgs>,
    ) -> Result<CallToolResult, McpError> {
        let root = self.effective_root(args.project_root.as_deref());
        let text = ops::run_traverse(
            root.as_deref(),
            &args.entity,
            args.direction.as_deref().unwrap_or("both"),
            args.edge_kinds.as_deref(),
            args.max_hops.unwrap_or(2),
            args.limit.unwrap_or(30),
            args.token_budget.unwrap_or(1500),
            false,
        )
        .map_err(|e| McpError::internal_error(e.to_string(), None))?;
        Ok(CallToolResult::success(vec![ContentBlock::text(text)]))
    }

    /// Find cross-subsystem architectural bridges or nearest shared substrates between two concept anchors.
    #[tool(
        name = "map_bridge",
        description = "Locate direct hub-damped paths between two distinct domain concepts/subsystems (e.g. vehicle velocity <-> grass movement), or return the nearest shared architectural substrate when no direct link exists yet."
    )]
    pub async fn map_bridge(
        &self,
        Parameters(args): Parameters<BridgeArgs>,
    ) -> Result<CallToolResult, McpError> {
        let root = self.effective_root(args.project_root.as_deref());
        let text = ops::run_bridge(
            root.as_deref(),
            &args.from_queries,
            &args.to_queries,
            args.max_hops.unwrap_or(5),
            args.max_paths.unwrap_or(5),
            args.token_budget.unwrap_or(1500),
            false,
        )
        .map_err(|e| McpError::internal_error(e.to_string(), None))?;
        Ok(CallToolResult::success(vec![ContentBlock::text(text)]))
    }

    /// Generate an on-demand visual map (offline Cytoscape HTML viewer or vertical Mermaid flowchart).
    #[tool(
        name = "map_view",
        description = "On-demand visualization ONLY when requested by the user: generates a self-contained offline mobile-touch Cytoscape HTML viewer, a compact vertical Mermaid flowchart TD (<=25 nodes), or a narrow ASCII tree."
    )]
    pub async fn map_view(
        &self,
        Parameters(args): Parameters<ViewArgs>,
    ) -> Result<CallToolResult, McpError> {
        let root = self.effective_root(args.project_root.as_deref());
        let out_path = args.output_path.map(PathBuf::from);
        let text = ops::run_view(
            root.as_deref(),
            args.format.as_deref().unwrap_or("html"),
            out_path.as_deref(),
            args.max_files.unwrap_or(600),
            args.max_nodes.unwrap_or(20),
        )
        .map_err(|e| McpError::internal_error(e.to_string(), None))?;
        Ok(CallToolResult::success(vec![ContentBlock::text(text)]))
    }

    /// Record or update a hash-anchored semantic domain annotation (auto-redacts secrets).
    #[tool(
        name = "map_annotate",
        description = "Save or update a concise semantic summary and domain tags for a directory, file, or symbol. Anchored to content hash for automatic stale detection; redacts <private> blocks and secrets."
    )]
    pub async fn map_annotate(
        &self,
        Parameters(args): Parameters<AnnotateArgs>,
    ) -> Result<CallToolResult, McpError> {
        let root = self.effective_root(args.project_root.as_deref());
        let tags = args.tags.unwrap_or_default();
        let invariants = args.invariants.unwrap_or_default();
        let text = ops::run_annotate(
            root.as_deref(),
            &args.target_id,
            &args.summary,
            &tags,
            &invariants,
        )
        .map_err(|e| McpError::internal_error(e.to_string(), None))?;
        Ok(CallToolResult::success(vec![ContentBlock::text(text)]))
    }
}

#[tool_handler]
impl ServerHandler for CodeAtlasMcp {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new("codeatlas", env!("CARGO_PKG_VERSION")))
            .with_instructions(
                "CodeAtlas: adaptive-scale polyglot codebase graph & architectural map. Start with map_overview, locate concepts with map_search, inspect dependencies with map_traverse, and optionally save domain notes with map_annotate.",
            )
    }
}

pub async fn serve_stdio(default_root: Option<PathBuf>) -> Result<()> {
    let server = CodeAtlasMcp::new(default_root);
    let service = server.serve(stdio()).await?;
    service.waiting().await?;
    Ok(())
}

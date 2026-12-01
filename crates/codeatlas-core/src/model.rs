use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScaleTier {
    Micro,
    Medium,
    Massive,
}

impl ScaleTier {
    pub fn from_file_count(count: usize) -> Self {
        if count < 100 {
            Self::Micro
        } else if count <= 5_000 {
            Self::Medium
        } else {
            Self::Massive
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Micro => "tier0_micro",
            Self::Medium => "tier1_medium",
            Self::Massive => "tier2_massive",
        }
    }

    pub fn from_str_lossy(s: &str) -> Self {
        match s {
            "tier0_micro" | "micro" => Self::Micro,
            "tier1_medium" | "medium" => Self::Medium,
            "tier2_massive" | "massive" => Self::Massive,
            _ => Self::Micro,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeKind {
    Repo,
    Subsystem,
    Directory,
    File,
    Type,
    Callable,
    DataChannel,
}

impl NodeKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Repo => "repo",
            Self::Subsystem => "subsystem",
            Self::Directory => "directory",
            Self::File => "file",
            Self::Type => "type",
            Self::Callable => "callable",
            Self::DataChannel => "data_channel",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "repo" => Some(Self::Repo),
            "subsystem" | "domain" => Some(Self::Subsystem),
            "directory" | "dir" => Some(Self::Directory),
            "file" => Some(Self::File),
            "type" | "class" | "struct" | "enum" | "trait" | "interface" => Some(Self::Type),
            "callable" | "function" | "method" | "fn" => Some(Self::Callable),
            "data_channel" | "channel" | "config" | "event" => Some(Self::DataChannel),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeKind {
    Contains,
    Imports,
    Extends,
    Implements,
    Calls,
    ReadsWrites,
    Emits,
    Subscribes,
    Configures,
}

impl EdgeKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Contains => "contains",
            Self::Imports => "imports",
            Self::Extends => "extends",
            Self::Implements => "implements",
            Self::Calls => "calls",
            Self::ReadsWrites => "reads_writes",
            Self::Emits => "emits",
            Self::Subscribes => "subscribes",
            Self::Configures => "configures",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "contains" => Some(Self::Contains),
            "imports" => Some(Self::Imports),
            "extends" => Some(Self::Extends),
            "implements" => Some(Self::Implements),
            "calls" => Some(Self::Calls),
            "reads_writes" => Some(Self::ReadsWrites),
            "emits" => Some(Self::Emits),
            "subscribes" => Some(Self::Subscribes),
            "configures" => Some(Self::Configures),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    ExactScip,
    ResolvedAst,
    HeuristicName,
    DynamicUncertain,
}

impl Confidence {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ExactScip => "exact_scip",
            Self::ResolvedAst => "resolved_ast",
            Self::HeuristicName => "heuristic_name",
            Self::DynamicUncertain => "dynamic_uncertain",
        }
    }

    pub fn from_str_lossy(s: &str) -> Self {
        match s {
            "exact_scip" => Self::ExactScip,
            "resolved_ast" => Self::ResolvedAst,
            "heuristic_name" => Self::HeuristicName,
            _ => Self::DynamicUncertain,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileRecord {
    pub path: String,
    pub language: String,
    pub content_hash: String,
    pub size_bytes: u64,
    pub line_count: u32,
    pub mtime_secs: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeRecord {
    pub id: String,
    pub kind: NodeKind,
    pub name: String,
    pub path: String,
    pub language: String,
    pub start_line: u32,
    pub end_line: u32,
    pub signature: String,
    pub doc: String,
    pub content_hash: String,
    pub rank_score: f64,
    pub subsystem: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EdgeRecord {
    pub src_id: String,
    pub dst_id: String,
    pub kind: EdgeKind,
    pub confidence: Confidence,
    pub metadata: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TraverseDirection {
    Outgoing,
    Incoming,
    Both,
}

impl TraverseDirection {
    pub fn parse(s: &str) -> Self {
        match s.to_ascii_lowercase().as_str() {
            "in" | "incoming" | "callers" | "upstream" => Self::Incoming,
            "out" | "outgoing" | "callees" | "downstream" => Self::Outgoing,
            _ => Self::Both,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchHit {
    pub id: String,
    pub kind: String,
    pub name: String,
    pub path: String,
    pub start_line: u32,
    pub end_line: u32,
    pub signature: String,
    pub score: f64,
    pub subsystem: String,
    pub annotation_summary: Option<String>,
    pub annotation_stale: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraverseItem {
    pub depth: u32,
    pub direction: String,
    pub edge_kind: String,
    pub confidence: String,
    pub node_id: String,
    pub node_kind: String,
    pub name: String,
    pub path: String,
    pub start_line: u32,
    pub signature: String,
    pub in_degree: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraverseReport {
    pub root_id: String,
    pub root_name: String,
    pub root_path: String,
    pub items: Vec<TraverseItem>,
    pub omitted_count: usize,
    pub has_uncertain_edges: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectorySummary {
    pub path: String,
    pub file_count: usize,
    pub symbol_count: usize,
    pub annotation: Option<String>,
    pub stale: bool,
    pub key_files: Vec<FileOutline>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileOutline {
    pub path: String,
    pub language: String,
    pub line_count: u32,
    pub symbols: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OverviewReport {
    pub project_id: String,
    pub root_path: String,
    pub scale_tier: ScaleTier,
    pub persistence_mode: String,
    pub file_count: usize,
    pub node_count: usize,
    pub edge_count: usize,
    pub languages: Vec<(String, usize)>,
    pub directories: Vec<DirectorySummary>,
    pub total_dirs: usize,
    pub annotated_count: usize,
    pub stale_annotations: Vec<String>,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SemanticAnnotation {
    pub target_id: String,
    pub source_layer: String,
    pub summary: String,
    pub tags: Vec<String>,
    pub invariants: Vec<String>,
    pub content_hash: String,
    pub lamport: u64,
    pub machine_id: String,
    pub updated_at: String,
    pub stale: bool,
}

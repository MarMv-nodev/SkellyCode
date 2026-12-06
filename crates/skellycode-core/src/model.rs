use serde::{Deserialize, Serialize};

/// Language-agnostic test file / test callable detector (Rust, Go, Python, JS/TS, C/C++).
pub fn is_test_entity(path: &str, kind: &str, name: &str) -> bool {
    let l = path.to_ascii_lowercase();
    let fname = l.rsplit('/').next().unwrap_or(l.as_str());
    let test_path = l.starts_with("tests/")
        || l.starts_with("test/")
        || l.contains("/tests/")
        || l.contains("/test/")
        || l.contains("/__tests__/")
        || l.ends_with("_test.go")
        || l.ends_with("_test.rs")
        || l.ends_with("_test.py")
        || l.contains(".test.")
        || l.contains(".spec.")
        || fname.starts_with("test_");
    if test_path {
        return true;
    }
    if kind == "callable" {
        let short = name.rsplit("::").next().unwrap_or(name);
        if short.starts_with("test_")
            || (short.starts_with("Test")
                && short.as_bytes().get(4).is_some_and(u8::is_ascii_uppercase))
        {
            return true;
        }
    }
    false
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScaleTier {
    Micro,
    Medium,
    Massive,
}

impl ScaleTier {
    pub fn from_file_count(n: usize) -> Self {
        if n < 100 {
            Self::Micro
        } else if n <= 5_000 {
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
        Some(match s.to_ascii_lowercase().as_str() {
            "repo" => Self::Repo,
            "subsystem" | "domain" => Self::Subsystem,
            "directory" | "dir" => Self::Directory,
            "file" => Self::File,
            "type" | "class" | "struct" | "enum" | "trait" | "interface" => Self::Type,
            "callable" | "function" | "method" | "fn" => Self::Callable,
            "data_channel" | "channel" | "config" | "event" => Self::DataChannel,
            _ => return None,
        })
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
        Some(match s.to_ascii_lowercase().as_str() {
            "contains" => Self::Contains,
            "imports" => Self::Imports,
            "extends" => Self::Extends,
            "implements" => Self::Implements,
            "calls" => Self::Calls,
            "reads_writes" => Self::ReadsWrites,
            "emits" => Self::Emits,
            "subscribes" => Self::Subscribes,
            "configures" => Self::Configures,
            _ => return None,
        })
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

/// Shared canonical subsystem classifier for file and directory paths.
pub fn subsystem_of(rel_path: &str, is_dir: bool) -> String {
    if rel_path.is_empty() || rel_path == "." {
        return "root".into();
    }
    let parts: Vec<&str> = rel_path.split('/').collect();
    let dir_depth = if is_dir {
        parts.len()
    } else {
        parts.len().saturating_sub(1)
    };
    if dir_depth >= 4 && parts[0] == "staging" && parts[1] == "src" {
        return format!("staging/src/{}/{}", parts[2], parts[3]);
    }
    if dir_depth >= 3 && parts[0] == "src" && matches!(parts[1], "vs" | "tools") {
        return format!("src/{}/{}", parts[1], parts[2]);
    }
    if dir_depth >= 2
        && matches!(
            parts[0],
            "crates"
                | "packages"
                | "services"
                | "apps"
                | "libs"
                | "engine"
                | "src"
                | "compiler"
                | "library"
                | "pkg"
                | "cmd"
                | "extensions"
                | "modules"
                | "drivers"
                | "internal"
        )
    {
        format!("{}/{}", parts[0], parts[1])
    } else if is_dir || parts.len() >= 2 {
        parts[0].to_string()
    } else {
        "root".into()
    }
}

/// Zero-dependency RFC 4648 Base64 encoder shared by Vault HTTP auth and HTML asset embedding.
pub fn base64_encode(input: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for c in input.chunks(3) {
        let v = ((c[0] as u32) << 16)
            | ((*c.get(1).unwrap_or(&0) as u32) << 8)
            | (*c.get(2).unwrap_or(&0) as u32);
        out.push(T[((v >> 18) & 63) as usize] as char);
        out.push(T[((v >> 12) & 63) as usize] as char);
        out.push(if c.len() > 1 {
            T[((v >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if c.len() > 2 {
            T[(v & 63) as usize] as char
        } else {
            '='
        });
    }
    out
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
    #[serde(default)]
    pub is_test: bool,
    #[serde(default)]
    pub is_public: bool,
}

impl NodeRecord {
    #[allow(clippy::too_many_arguments)]
    pub fn simple(
        id: impl Into<String>,
        kind: NodeKind,
        name: impl Into<String>,
        path: impl Into<String>,
        language: impl Into<String>,
        content_hash: impl Into<String>,
        rank_score: f64,
        subsystem: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            kind,
            name: name.into(),
            path: path.into(),
            language: language.into(),
            start_line: 1,
            end_line: 1,
            signature: String::new(),
            doc: String::new(),
            content_hash: content_hash.into(),
            rank_score,
            subsystem: subsystem.into(),
            is_test: false,
            is_public: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EdgeRecord {
    pub src_id: String,
    pub dst_id: String,
    pub kind: EdgeKind,
    pub confidence: Confidence,
    pub metadata: String,
}

impl EdgeRecord {
    pub fn new(
        src: impl Into<String>,
        dst: impl Into<String>,
        kind: EdgeKind,
        confidence: Confidence,
        metadata: impl Into<String>,
    ) -> Self {
        Self {
            src_id: src.into(),
            dst_id: dst.into(),
            kind,
            confidence,
            metadata: metadata.into(),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subsystem_of_handles_massive_monorepo_layouts_and_preserves_crates() {
        assert_eq!(
            subsystem_of("crates/skellycode-core/src/lib.rs", false),
            "crates/skellycode-core"
        );
        assert_eq!(
            subsystem_of("compiler/rustc_parse/src/lib.rs", false),
            "compiler/rustc_parse"
        );
        assert_eq!(
            subsystem_of("library/core/src/lib.rs", false),
            "library/core"
        );
        assert_eq!(
            subsystem_of("pkg/scheduler/scheduler.go", false),
            "pkg/scheduler"
        );
        assert_eq!(
            subsystem_of("src/vs/editor/common/model/textModel.ts", false),
            "src/vs/editor"
        );
        assert_eq!(
            subsystem_of("src/tools/cargo/src/main.rs", false),
            "src/tools/cargo"
        );
        assert_eq!(
            subsystem_of("staging/src/k8s.io/apiserver/pkg/server.go", false),
            "staging/src/k8s.io/apiserver"
        );
        assert_eq!(
            subsystem_of("extensions/git/src/main.ts", false),
            "extensions/git"
        );
        assert_eq!(
            subsystem_of("modules/gdscript/gdscript.cpp", false),
            "modules/gdscript"
        );
    }
}

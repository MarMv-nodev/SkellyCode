use crate::identity::{resolve_project_identity, resolve_project_paths};
use crate::model::{EdgeKind, NodeKind, SearchHit, TraverseDirection, TraverseReport};
use crate::store::{BridgeNodeLite, CompactEdge, DEFAULT_MAX_BRIDGE_NODES, SkellyStore};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

/// Returns true for canonical cross-repository bridge channels that share identity across repos.
#[inline]
pub fn is_shared_federated_channel(id: &str) -> bool {
    id.starts_with("chan:idl:") || id.starts_with("chan:event:") || id.starts_with("chan:env:")
}

/// Namespace a repository-local node ID for federated queries, keeping shared channels canonical.
pub fn federated_node_id(repo_name: &str, raw_id: &str) -> String {
    if is_shared_federated_channel(raw_id) {
        raw_id.to_string()
    } else {
        format!("repo::{repo_name}::{raw_id}")
    }
}

/// Parse a federated node ID (`repo::<name>::<raw_id>`) if namespaced.
pub fn parse_federated_node_id(id: &str) -> Option<(&str, &str)> {
    let rest = id.strip_prefix("repo::")?;
    let (repo, raw) = rest.split_once("::")?;
    if repo.is_empty() || raw.is_empty() {
        return None;
    }
    Some((repo, raw))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FederatedRepoSpec {
    pub name: String,
    pub path: String,
    #[serde(default)]
    pub db_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceManifest {
    pub repos: Vec<FederatedRepoSpec>,
}

impl WorkspaceManifest {
    pub fn load(manifest_path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(manifest_path).with_context(|| {
            format!(
                "failed reading workspace manifest {}",
                manifest_path.display()
            )
        })?;
        let manifest: Self = toml::from_str(&raw).with_context(|| {
            format!(
                "invalid workspace manifest TOML {}",
                manifest_path.display()
            )
        })?;
        if manifest.repos.is_empty() {
            bail!(
                "workspace manifest {} declares no repositories",
                manifest_path.display()
            );
        }
        Ok(manifest)
    }
}

pub struct FederatedRepo {
    pub name: String,
    pub root: PathBuf,
    pub db_path: PathBuf,
    pub store: SkellyStore,
}

pub struct FederatedWorkspace {
    pub manifest_path: PathBuf,
    pub repos: Vec<FederatedRepo>,
}

impl FederatedWorkspace {
    /// Open all repositories declared in a `.skellycode/workspace.toml` manifest in strictly read-only mode.
    pub fn open(manifest_path: &Path) -> Result<Self> {
        let canon_manifest =
            dunce::canonicalize(manifest_path).unwrap_or_else(|_| manifest_path.to_path_buf());
        let manifest = WorkspaceManifest::load(&canon_manifest)?;
        let parent = canon_manifest.parent().unwrap_or_else(|| Path::new("."));
        // If manifest is inside `.skellycode/workspace.toml`, resolve relative paths from the repo/workspace root above `.skellycode`.
        let base_dir = if parent.file_name().is_some_and(|n| n == ".skellycode") {
            parent.parent().unwrap_or(parent)
        } else {
            parent
        };

        let mut repos = Vec::with_capacity(manifest.repos.len());
        let mut seen_names = HashSet::new();
        for spec in manifest.repos {
            let name = spec.name.trim().to_string();
            if name.is_empty()
                || name.contains("::")
                || name.contains('/')
                || name.contains('\\')
                || name.chars().any(char::is_whitespace)
                || !seen_names.insert(name.clone())
            {
                bail!("invalid or duplicate federated repo name '{}'", spec.name);
            }
            let raw_root = PathBuf::from(&spec.path);
            let root = if raw_root.is_absolute() {
                raw_root
            } else {
                base_dir.join(raw_root)
            };
            let root = dunce::canonicalize(&root).unwrap_or(root);
            let db_path = match spec.db_path {
                Some(p) => {
                    let pb = PathBuf::from(&p);
                    let resolved = if pb.is_absolute() {
                        pb
                    } else {
                        base_dir.join(pb)
                    };
                    let meta = fs::symlink_metadata(&resolved).with_context(|| {
                        format!("failed inspecting federated db_path {}", resolved.display())
                    })?;
                    if meta.file_type().is_symlink() || !meta.is_file() {
                        bail!(
                            "refusing non-regular or symlink federated db_path {}",
                            resolved.display()
                        );
                    }
                    resolved
                }
                None => {
                    let id = resolve_project_identity(&root)?;
                    resolve_project_paths(&id)?.db_path
                }
            };
            let store = SkellyStore::open_read_only(&db_path).with_context(|| {
                format!(
                    "failed opening federated repo '{name}' index at {} (index it first)",
                    db_path.display()
                )
            })?;
            repos.push(FederatedRepo {
                name,
                root,
                db_path,
                store,
            });
        }
        Ok(Self {
            manifest_path: canon_manifest,
            repos,
        })
    }

    pub fn federated_search(
        &self,
        query: &str,
        scope: Option<&str>,
        kind: Option<NodeKind>,
        limit: usize,
    ) -> Result<Vec<SearchHit>> {
        let mut all_hits = Vec::new();
        let mut seen_ids = HashSet::new();
        for repo in &self.repos {
            // If scope starts with `<repo_name>/` or equals `<repo_name>`, restrict to that repo.
            let local_scope =
                match scope {
                    Some(s) => {
                        let s_trim = s.trim_start_matches("./");
                        if s_trim == repo.name {
                            None
                        } else if let Some(rest) = s_trim.strip_prefix(&format!("{}/", repo.name)) {
                            Some(rest)
                        } else if self.repos.iter().any(|r| {
                            s_trim == r.name || s_trim.starts_with(&format!("{}/", r.name))
                        }) {
                            continue;
                        } else {
                            Some(s_trim)
                        }
                    }
                    None => None,
                };
            for mut hit in repo.store.search(query, local_scope, kind, limit)? {
                let fid = federated_node_id(&repo.name, &hit.id);
                if !seen_ids.insert(fid.clone()) {
                    continue;
                }
                hit.id = fid;
                if !is_shared_federated_channel(&hit.id) {
                    hit.path = format!("{}/{}", repo.name, hit.path);
                    hit.subsystem = format!("{}/{}", repo.name, hit.subsystem);
                }
                all_hits.push(hit);
            }
        }
        all_hits.sort_by(|a, b| b.score.total_cmp(&a.score));
        all_hits.truncate(limit);
        Ok(all_hits)
    }

    pub fn federated_traverse(
        &self,
        entity_query: &str,
        direction: TraverseDirection,
        edge_kinds: Option<&[EdgeKind]>,
        max_hops: u32,
        limit: usize,
    ) -> Result<Option<TraverseReport>> {
        let (target_repo_idx, local_query) =
            if let Some((rname, raw)) = parse_federated_node_id(entity_query) {
                let Some(idx) = self.repos.iter().position(|r| r.name == rname) else {
                    return Ok(None);
                };
                (idx, raw.to_string())
            } else {
                let mut found = None;
                for (idx, repo) in self.repos.iter().enumerate() {
                    if repo.store.resolve_entity_id(entity_query)?.is_some() {
                        found = Some(idx);
                        break;
                    }
                }
                let Some(idx) = found else {
                    return Ok(None);
                };
                (idx, entity_query.to_string())
            };

        let primary = &self.repos[target_repo_idx];
        let Some(mut report) =
            primary
                .store
                .traverse(&local_query, direction, edge_kinds, max_hops, limit)?
        else {
            return Ok(None);
        };
        report.root_id = federated_node_id(&primary.name, &report.root_id);
        if !is_shared_federated_channel(&report.root_id) {
            report.root_path = format!("{}/{}", primary.name, report.root_path);
        }

        let mut shared_channels: Vec<(String, u32)> = Vec::new();
        if is_shared_federated_channel(&report.root_id) {
            shared_channels.push((report.root_id.clone(), 0));
        }
        for item in &mut report.items {
            if is_shared_federated_channel(&item.node_id) {
                shared_channels.push((item.node_id.clone(), item.depth));
            } else {
                item.node_id = federated_node_id(&primary.name, &item.node_id);
                if !item.path.is_empty() {
                    item.path = format!("{}/{}", primary.name, item.path);
                }
            }
        }

        // Cross shared canonical channels (`chan:idl:*`, `chan:event:*`, `chan:env:*`) into peer repos.
        let mut seen_cross: HashSet<(String, String, String)> = report
            .items
            .iter()
            .map(|e| (e.direction.clone(), e.edge_kind.clone(), e.node_id.clone()))
            .collect();
        for (chan_id, chan_depth) in shared_channels {
            let rem_hops = max_hops.saturating_sub(chan_depth);
            if rem_hops == 0 {
                continue;
            }
            for (idx, peer) in self.repos.iter().enumerate() {
                if idx == target_repo_idx {
                    continue;
                }
                if let Some(peer_rep) = peer
                    .store
                    .traverse(&chan_id, direction, edge_kinds, rem_hops, limit)?
                {
                    report.has_uncertain_edges |= peer_rep.has_uncertain_edges;
                    for mut pe in peer_rep.items {
                        let fid = federated_node_id(&peer.name, &pe.node_id);
                        let key = (pe.direction.clone(), pe.edge_kind.clone(), fid.clone());
                        if !seen_cross.insert(key) {
                            continue;
                        }
                        pe.depth += chan_depth;
                        pe.node_id = fid;
                        if !pe.path.is_empty() && !is_shared_federated_channel(&pe.node_id) {
                            pe.path = format!("{}/{}", peer.name, pe.path);
                        }
                        report.items.push(pe);
                    }
                }
            }
        }

        if report.items.len() > limit {
            report.omitted_count += report.items.len() - limit;
            report.items.truncate(limit);
        }
        Ok(Some(report))
    }

    /// Merge all federated repos into a single bounded bridge snapshot where canonical shared channels
    /// (`chan:idl:*`, `chan:event:*`, `chan:env:*`) unify across repository boundaries.
    #[allow(clippy::type_complexity)]
    pub fn export_federated_bridge_snapshot(
        &self,
        max_nodes: usize,
    ) -> Result<(Vec<BridgeNodeLite>, Vec<(u32, u32, CompactEdge)>)> {
        let cap = if max_nodes == 0 {
            DEFAULT_MAX_BRIDGE_NODES
        } else {
            max_nodes
        };
        let per_repo_cap = (cap / self.repos.len().max(1)).max(1000);
        let mut merged_nodes: Vec<BridgeNodeLite> = Vec::new();
        let mut id_to_global: HashMap<String, u32> = HashMap::new();
        let mut merged_edges: Vec<(u32, u32, CompactEdge)> = Vec::new();

        for repo in &self.repos {
            let (nodes, edges) = repo.store.export_bridge_snapshot_bounded(per_repo_cap)?;
            let mut local_to_global: Vec<u32> = Vec::with_capacity(nodes.len());
            for mut n in nodes {
                let is_shared = is_shared_federated_channel(&n.id);
                let fid = federated_node_id(&repo.name, &n.id);
                if let Some(&existing_idx) = id_to_global.get(&fid) {
                    local_to_global.push(existing_idx);
                } else {
                    let gidx = merged_nodes.len() as u32;
                    n.id = fid.clone();
                    if !is_shared && !n.path.is_empty() {
                        n.path = format!("{}/{}", repo.name, n.path);
                    }
                    merged_nodes.push(n);
                    id_to_global.insert(fid, gidx);
                    local_to_global.push(gidx);
                }
            }
            for (u, v, e) in edges {
                if let (Some(&gu), Some(&gv)) = (
                    local_to_global.get(u as usize),
                    local_to_global.get(v as usize),
                ) {
                    merged_edges.push((gu, gv, e));
                }
            }
        }

        Ok((merged_nodes, merged_edges))
    }

    pub fn resolve_entity_id(&self, query: &str) -> Result<Option<(String, String, String)>> {
        if let Some((rname, raw)) = parse_federated_node_id(query) {
            if let Some(repo) = self.repos.iter().find(|r| r.name == rname)
                && let Some((id, name, path)) = repo.store.resolve_entity_id(raw)?
            {
                let fid = federated_node_id(&repo.name, &id);
                let fpath = if is_shared_federated_channel(&fid) {
                    path
                } else {
                    format!("{}/{path}", repo.name)
                };
                return Ok(Some((fid, name, fpath)));
            }
            return Ok(None);
        }
        for repo in &self.repos {
            if let Some((id, name, path)) = repo.store.resolve_entity_id(query)? {
                let fid = federated_node_id(&repo.name, &id);
                let fpath = if is_shared_federated_channel(&fid) {
                    path
                } else {
                    format!("{}/{path}", repo.name)
                };
                return Ok(Some((fid, name, fpath)));
            }
        }
        Ok(None)
    }
}

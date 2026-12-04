//! Lazy on-demand local CPU embeddings (Tier 2 Massive repos) + Reciprocal Rank Fusion (RRF).

use crate::identity::base_cache_dir;
use crate::model::{ScaleTier, SearchHit};
use anyhow::{Context, Result, bail};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex, OnceLock};

pub const DEFAULT_LOCAL_MODEL: &str = "minishlab/potion-base-8M";
pub const RRF_K: f64 = 60.0;

pub fn should_activate_embeddings(tier: ScaleTier, policy: &str) -> bool {
    match policy.trim().to_ascii_lowercase().as_str() {
        "off" | "false" | "disabled" | "none" => false,
        "on" | "always" | "true" | "model2vec" => true,
        _ => tier == ScaleTier::Massive,
    }
}

pub fn models_cache_dir() -> Result<PathBuf> { Ok(base_cache_dir()?.join("models")) }

pub fn encode_f32_blob(vec: &[f32]) -> Vec<u8> {
    vec.iter().flat_map(|v| v.to_le_bytes()).collect()
}

pub fn decode_f32_blob(bytes: &[u8]) -> Vec<f32> {
    bytes.chunks_exact(4).map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]])).collect()
}

pub fn l2_normalize(vec: &mut [f32]) {
    let norm = vec.iter().map(|v| v * v).sum::<f32>().sqrt();
    if norm > 1e-12 { for v in vec { *v /= norm; } }
}

pub fn cosine_similarity(a: &[f32], b: &[f32]) -> f32 {
    if a.len() != b.len() || a.is_empty() { return 0.0; }
    let (mut dot, mut na, mut nb) = (0.0f32, 0.0f32, 0.0f32);
    for (&x, &y) in a.iter().zip(b) { dot += x * y; na += x * x; nb += y * y; }
    let denom = na.sqrt() * nb.sqrt();
    if denom > 1e-12 { dot / denom } else { 0.0 }
}

/// Zero-allocation cosine similarity directly over little-endian `f32` SQLite BLOBs.
pub fn cosine_similarity_le_bytes(a: &[f32], blob: &[u8]) -> f32 {
    if blob.len() != a.len() * 4 || a.is_empty() { return 0.0; }
    let (mut dot, mut na, mut nb) = (0.0f32, 0.0f32, 0.0f32);
    for (&x, chunk) in a.iter().zip(blob.chunks_exact(4)) {
        let y = f32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        dot += x * y;
        na += x * x;
        nb += y * y;
    }
    let denom = na.sqrt() * nb.sqrt();
    if denom > 1e-12 { dot / denom } else { 0.0 }
}

pub fn rrf_fuse_hits(
    bm25_hits: Vec<SearchHit>, vec_ranked: &[(String, f32)],
    extra_lookup: impl Fn(&str) -> Option<SearchHit>, limit: usize,
) -> Vec<SearchHit> {
    let (mut scores, mut map) = (HashMap::<String, f64>::new(), HashMap::<String, SearchHit>::new());
    for (r, hit) in bm25_hits.into_iter().enumerate() {
        *scores.entry(hit.id.clone()).or_default() += 1.0 / (RRF_K + r as f64 + 1.0);
        map.insert(hit.id.clone(), hit);
    }
    for (r, (id, sim)) in vec_ranked.iter().enumerate() {
        if *sim <= 0.08 { continue; }
        *scores.entry(id.clone()).or_default() += 1.0 / (RRF_K + r as f64 + 1.0);
        if !map.contains_key(id) {
            if let Some(h) = extra_lookup(id) { map.insert(id.clone(), h); }
        }
    }
    let mut fused: Vec<SearchHit> = map.into_values().map(|mut h| { h.score = scores[&h.id]; h }).collect();
    fused.sort_by(|a, b| b.score.total_cmp(&a.score).then_with(|| a.id.cmp(&b.id)));
    fused.truncate(limit);
    fused
}

fn download_file_atomic(url: &str, dest: &Path) -> Result<()> {
    if let Some(p) = dest.parent() { fs::create_dir_all(p)?; }
    let tmp = dest.with_extension("download.tmp");
    let out = Command::new("curl").args(["-fsSL", "--retry", "2", "-o"]).arg(&tmp).arg(url)
        .output().context("failed to execute `curl` to download embedding model")?;
    if !out.status.success() {
        let _ = fs::remove_file(&tmp);
        bail!("failed downloading {url}: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    fs::rename(&tmp, dest)?;
    Ok(())
}

/// Pure-Rust Model2Vec inference engine (WordPiece tokenizer + F32 safetensors lookup table).
pub struct LocalEmbedder {
    pub model_id: String, vocab: HashMap<String, usize>, subword_prefix: String,
    unk_id: Option<usize>, dims: usize, vocab_size: usize, weights: Vec<f32>,
}

impl LocalEmbedder {
    pub fn load_or_download(model_id: &str) -> Result<Self> {
        let slug: String = model_id.chars().map(|c| if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') { c } else { '_' }).collect();
        let dir = models_cache_dir()?.join(slug);
        for fname in ["tokenizer.json", "model.safetensors"] {
            let p = dir.join(fname);
            if !p.exists() { download_file_atomic(&format!("https://huggingface.co/{model_id}/resolve/main/{fname}"), &p)?; }
        }
        Self::load_from_dir(model_id, &dir)
    }

    /// Process-wide cached loader keyed by `(models_cache_dir, model_id)` so persistent MCP servers
    /// never re-read the ~30 MB safetensors file from disk on every Tier 2 search.
    pub fn load_or_download_cached(model_id: &str) -> Result<Arc<Self>> {
        static CACHE: OnceLock<Mutex<HashMap<(PathBuf, String), Arc<LocalEmbedder>>>> = OnceLock::new();
        let key = (models_cache_dir()?, model_id.to_string());
        let map = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
        if let Some(existing) = map.lock().unwrap_or_else(|e| e.into_inner()).get(&key) {
            return Ok(Arc::clone(existing));
        }
        let loaded = Arc::new(Self::load_or_download(model_id)?);
        map.lock().unwrap_or_else(|e| e.into_inner()).insert(key, Arc::clone(&loaded));
        Ok(loaded)
    }

    pub fn load_from_dir(model_id: &str, dir: &Path) -> Result<Self> {
        let tok: serde_json::Value = serde_json::from_str(&fs::read_to_string(dir.join("tokenizer.json")).context("failed reading tokenizer.json")?).context("invalid tokenizer.json")?;
        let model_obj = tok.get("model").context("tokenizer.json missing `model` object")?;
        let subword_prefix = model_obj.get("continuing_subword_prefix").and_then(|v| v.as_str()).unwrap_or("##").to_string();
        let vocab_obj = model_obj.get("vocab").and_then(|v| v.as_object()).context("unsupported tokenizer.json vocab format")?;
        let vocab: HashMap<String, usize> = vocab_obj.iter().filter_map(|(k, v)| v.as_u64().map(|id| (k.clone(), id as usize))).collect();
        let unk_id = vocab.get("[UNK]").copied();

        let raw = fs::read(dir.join("model.safetensors")).context("failed reading model.safetensors")?;
        if raw.len() < 16 { bail!("corrupt model.safetensors (too small)"); }
        let data_start = 8usize.checked_add(u64::from_le_bytes(raw[0..8].try_into()?) as usize).context("safetensors header overflow")?;
        if data_start > raw.len() { bail!("corrupt model.safetensors (header exceeds file size)"); }
        let hdr: serde_json::Value = serde_json::from_slice(&raw[8..data_start]).context("invalid safetensors JSON header")?;
        let emb = hdr.get("embeddings").context("safetensors missing `embeddings` tensor")?;
        let dtype = emb.get("dtype").and_then(|v| v.as_str()).unwrap_or("");
        if dtype != "F32" { bail!("unsupported embeddings dtype '{dtype}' (expected F32)"); }
        let shape = emb.get("shape").and_then(|v| v.as_array()).filter(|a| a.len() == 2).context("expected 2D embeddings tensor")?;
        let (vocab_size, dims) = (shape[0].as_u64().context("vocab_size")? as usize, shape[1].as_u64().context("dims")? as usize);
        let offs = emb.get("data_offsets").and_then(|v| v.as_array()).context("missing data_offsets")?;
        let (s, e) = (offs[0].as_u64().context("off0")? as usize, offs[1].as_u64().context("off1")? as usize);
        let slice = raw.get(data_start + s..data_start + e).context("safetensors data_offsets out of bounds")?;
        if slice.len() != vocab_size * dims * 4 { bail!("embeddings byte length mismatch"); }

        Ok(Self { model_id: model_id.into(), vocab, subword_prefix, unk_id, dims, vocab_size, weights: decode_f32_blob(slice) })
    }

    pub fn dims(&self) -> usize { self.dims }

    fn tokenize_ids(&self, text: &str) -> Vec<usize> {
        let mut ids = Vec::new();
        for w in text.split(|c: char| !c.is_alphanumeric()).filter(|w| !w.is_empty()) {
            let lower = w.to_ascii_lowercase();
            if let Some(&id) = self.vocab.get(&lower) { ids.push(id); continue; }
            let chars: Vec<char> = lower.chars().collect();
            let (mut start, mut word_ids, mut ok) = (0, Vec::new(), true);
            while start < chars.len() {
                let found = (start + 1..=chars.len()).rev().find_map(|end| {
                    let piece: String = chars[start..end].iter().collect();
                    let cand = if start == 0 { piece } else { format!("{}{piece}", self.subword_prefix) };
                    self.vocab.get(&cand).map(|&id| (id, end))
                });
                if let Some((id, next)) = found { word_ids.push(id); start = next; } else { ok = false; break; }
            }
            if ok { ids.extend(word_ids); } else if let Some(u) = self.unk_id { ids.push(u); }
        }
        ids
    }

    pub fn embed_one(&self, text: &str) -> Vec<f32> {
        let mut acc = vec![0.0f32; self.dims];
        let mut count = 0usize;
        for id in self.tokenize_ids(text) {
            if id < self.vocab_size {
                for (a, &w) in acc.iter_mut().zip(&self.weights[id * self.dims..(id + 1) * self.dims]) { *a += w; }
                count += 1;
            }
        }
        if count > 0 {
            let inv = 1.0 / count as f32;
            for a in &mut acc { *a *= inv; }
            l2_normalize(&mut acc);
        }
        acc
    }

    pub fn embed_batch(&self, texts: &[String]) -> Vec<Vec<f32>> {
        texts.iter().map(|t| self.embed_one(t)).collect()
    }
}

pub fn dir_size_bytes(dir: &Path) -> u64 {
    let Ok(rd) = fs::read_dir(dir) else { return 0; };
    rd.flatten().map(|e| {
        let p = e.path();
        if p.is_dir() { dir_size_bytes(&p) } else { e.metadata().map(|m| m.len()).unwrap_or(0) }
    }).sum()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::notes::atomic_write;

    fn mk_hit(id: &str, name: &str, score: f64) -> SearchHit {
        SearchHit {
            id: id.into(), kind: "file".into(), name: name.into(), path: format!("src/{name}"),
            start_line: 1, end_line: 10, signature: String::new(), score, subsystem: "src".into(),
            annotation_summary: None, annotation_stale: false,
        }
    }

    #[test]
    fn auto_policy_keeps_tier0_and_tier1_at_zero_downloads() {
        assert!(!should_activate_embeddings(ScaleTier::Micro, "auto") && !should_activate_embeddings(ScaleTier::Medium, "auto"));
        assert!(should_activate_embeddings(ScaleTier::Massive, "auto") && should_activate_embeddings(ScaleTier::Micro, "on") && !should_activate_embeddings(ScaleTier::Massive, "off"));
    }

    #[test]
    fn pure_rust_model2vec_loader_tokenizes_and_ranks_semantics() {
        let tmp = tempfile::tempdir().unwrap();
        let tok = serde_json::json!({"model":{"type":"WordPiece","continuing_subword_prefix":"##","vocab":{"[UNK]":0,"grass":1,"foliage":2,"vehicle":3,"##bend":4}}});
        atomic_write(&tmp.path().join("tokenizer.json"), tok.to_string().as_bytes()).unwrap();
        let rows: [[f32; 4]; 5] = [[0.,0.,0.,1.],[0.95,0.3,0.,0.],[0.92,0.38,0.,0.],[0.,0.,1.,0.],[0.85,0.5,0.,0.]];
        let tensor: Vec<u8> = rows.into_iter().flatten().flat_map(f32::to_le_bytes).collect();
        let hdr = serde_json::json!({"embeddings":{"dtype":"F32","shape":[5,4],"data_offsets":[0,tensor.len()]}}).to_string();
        let mut bytes = (hdr.len() as u64).to_le_bytes().to_vec();
        bytes.extend_from_slice(hdr.as_bytes()); bytes.extend_from_slice(&tensor);
        atomic_write(&tmp.path().join("model.safetensors"), &bytes).unwrap();

        let emb = LocalEmbedder::load_from_dir("test-model", tmp.path()).unwrap();
        assert_eq!(emb.dims(), 4);
        assert!(cosine_similarity(&emb.embed_one("grass"), &emb.embed_one("foliagebend")) > 0.9);
        assert!(cosine_similarity(&emb.embed_one("grass"), &emb.embed_one("vehicle")) < 0.1);
    }

    #[test]
    fn rrf_fusion_boosts_consensus_and_surfaces_semantic_only_hits() {
        let fused = rrf_fuse_hits(
            vec![mk_hit("file:a.rs", "a.rs", 10.0), mk_hit("file:b.rs", "b.rs", 8.0)],
            &[("file:b.rs".into(), 0.85), ("file:foliage.rs".into(), 0.82)],
            |id| (id == "file:foliage.rs").then(|| mk_hit("file:foliage.rs", "foliage.rs", 0.0)),
            5,
        );
        assert_eq!(fused[0].id, "file:b.rs");
        assert!(fused.iter().any(|h| h.id == "file:foliage.rs"));
    }
}

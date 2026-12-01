//! Lazy on-demand local CPU embeddings (Tier 2 Massive repos) + Reciprocal Rank Fusion (RRF).
//! - Tier 0 (Micro) and Tier 1 (Medium): ZERO downloads, ZERO embedding overhead.
//! - Tier 2 (Massive, >5,000 files) or explicit `embeddings = "on"`: downloads a compact
//!   Model2Vec static model (`minishlab/potion-base-8M`, 28.8 MB, gated=False) once into
//!   `~/.cache/codeatlas/models/` and runs WordPiece + safetensors lookup in 100% pure Rust
//!   (zero C++, zero ONNX Runtime, zero clang/g++, ~35-50 MB RAM, thousands of cards/sec on CPU).

use crate::identity::base_cache_dir;
use crate::model::{ScaleTier, SearchHit};
#[cfg(test)]
use crate::notes::atomic_write;
use anyhow::{Context, Result, bail};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const DEFAULT_LOCAL_MODEL: &str = "minishlab/potion-base-8M";
pub const RRF_K: f64 = 60.0;

/// Decides whether local embeddings should activate for a repository.
/// In `auto` mode: strictly OFF for Micro/Medium repos (0 MB downloaded), ON for Massive Tier 2.
pub fn should_activate_embeddings(tier: ScaleTier, policy: &str) -> bool {
    match policy.trim().to_ascii_lowercase().as_str() {
        "off" | "false" | "disabled" | "none" => false,
        "on" | "always" | "true" | "model2vec" => true,
        _ => tier == ScaleTier::Massive,
    }
}

pub fn models_cache_dir() -> Result<PathBuf> {
    Ok(base_cache_dir()?.join("models"))
}

pub fn encode_f32_blob(vec: &[f32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(vec.len() * 4);
    for &v in vec {
        out.extend_from_slice(&v.to_le_bytes());
    }
    out
}

pub fn decode_f32_blob(bytes: &[u8]) -> Vec<f32> {
    bytes
        .chunks_exact(4)
        .map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect()
}

pub fn l2_normalize(vec: &mut [f32]) {
    let norm: f32 = vec.iter().map(|v| v * v).sum::<f32>().sqrt();
    if norm > 1e-12 {
        for v in vec.iter_mut() {
            *v /= norm;
        }
    }
}

pub fn cosine_similarity(a: &[f32], b: &[f32]) -> f32 {
    if a.len() != b.len() || a.is_empty() {
        return 0.0;
    }
    let mut dot = 0.0f32;
    let mut na = 0.0f32;
    let mut nb = 0.0f32;
    for (&x, &y) in a.iter().zip(b.iter()) {
        dot += x * y;
        na += x * x;
        nb += y * y;
    }
    let denom = na.sqrt() * nb.sqrt();
    if denom > 1e-12 { dot / denom } else { 0.0 }
}

/// Fuses BM25 ranked hits with vector ranked `(entity_id, similarity)` results
/// using Reciprocal Rank Fusion: `RRF(d) = 1/(k + r_bm25) + 1/(k + r_vec)`.
pub fn rrf_fuse_hits(
    bm25_hits: Vec<SearchHit>,
    vec_ranked: &[(String, f32)],
    extra_lookup: impl Fn(&str) -> Option<SearchHit>,
    limit: usize,
) -> Vec<SearchHit> {
    let mut scores: HashMap<String, f64> = HashMap::new();
    let mut hit_map: HashMap<String, SearchHit> = HashMap::new();

    for (rank, hit) in bm25_hits.into_iter().enumerate() {
        let contrib = 1.0 / (RRF_K + (rank as f64) + 1.0);
        *scores.entry(hit.id.clone()).or_insert(0.0) += contrib;
        hit_map.insert(hit.id.clone(), hit);
    }

    for (rank, (id, sim)) in vec_ranked.iter().enumerate() {
        if *sim <= 0.08 {
            continue;
        }
        let contrib = 1.0 / (RRF_K + (rank as f64) + 1.0);
        *scores.entry(id.clone()).or_insert(0.0) += contrib;
        if !hit_map.contains_key(id) {
            if let Some(h) = extra_lookup(id) {
                hit_map.insert(id.clone(), h);
            }
        }
    }

    let mut fused: Vec<SearchHit> = hit_map
        .into_values()
        .map(|mut h| {
            h.score = scores.get(&h.id).copied().unwrap_or(0.0);
            h
        })
        .collect();
    fused.sort_by(|a, b| {
        b.score
            .partial_cmp(&a.score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.id.cmp(&b.id))
    });
    fused.truncate(limit);
    fused
}

fn model_slug(model_id: &str) -> String {
    model_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn download_file_atomic(url: &str, dest: &Path) -> Result<()> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = dest.with_extension("download.tmp");
    let output = Command::new("curl")
        .args(["-fsSL", "--retry", "2", "-o"])
        .arg(&tmp)
        .arg(url)
        .output()
        .context("failed to execute `curl` to download embedding model; ensure curl is installed")?;
    if !output.status.success() {
        let _ = fs::remove_file(&tmp);
        bail!(
            "failed downloading {url}: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    fs::rename(&tmp, dest)?;
    Ok(())
}

/// Pure-Rust Model2Vec inference engine (WordPiece tokenizer + F32 safetensors lookup table).
pub struct LocalEmbedder {
    pub model_id: String,
    vocab: HashMap<String, usize>,
    subword_prefix: String,
    unk_id: Option<usize>,
    dims: usize,
    vocab_size: usize,
    weights: Vec<f32>,
}

impl LocalEmbedder {
    /// Loads a Model2Vec model from `~/.cache/codeatlas/models/<slug>/`, downloading
    /// `tokenizer.json` + `model.safetensors` from HuggingFace once on demand if missing.
    pub fn load_or_download(model_id: &str) -> Result<Self> {
        let dir = models_cache_dir()?.join(model_slug(model_id));
        let tok_path = dir.join("tokenizer.json");
        let weights_path = dir.join("model.safetensors");

        if !tok_path.exists() {
            let url = format!("https://huggingface.co/{model_id}/resolve/main/tokenizer.json");
            download_file_atomic(&url, &tok_path)?;
        }
        if !weights_path.exists() {
            let url = format!("https://huggingface.co/{model_id}/resolve/main/model.safetensors");
            download_file_atomic(&url, &weights_path)?;
        }

        Self::load_from_dir(model_id, &dir)
    }

    pub fn load_from_dir(model_id: &str, dir: &Path) -> Result<Self> {
        let tok_raw = fs::read_to_string(dir.join("tokenizer.json"))
            .context("failed reading tokenizer.json")?;
        let tok_json: serde_json::Value =
            serde_json::from_str(&tok_raw).context("invalid tokenizer.json")?;
        let model_obj = tok_json
            .get("model")
            .context("tokenizer.json missing `model` object")?;

        let subword_prefix = model_obj
            .get("continuing_subword_prefix")
            .and_then(|v| v.as_str())
            .unwrap_or("##")
            .to_string();

        let mut vocab = HashMap::new();
        if let Some(obj) = model_obj.get("vocab").and_then(|v| v.as_object()) {
            vocab.reserve(obj.len());
            for (k, v) in obj {
                if let Some(id) = v.as_u64() {
                    vocab.insert(k.clone(), id as usize);
                }
            }
        } else {
            bail!("unsupported tokenizer.json vocab format (expected WordPiece map)");
        }
        let unk_id = vocab.get("[UNK]").copied();

        // Parse safetensors binary layout: [8-byte LE header len][UTF-8 JSON header][tensor bytes]
        let raw = fs::read(dir.join("model.safetensors"))
            .context("failed reading model.safetensors")?;
        if raw.len() < 16 {
            bail!("corrupt model.safetensors (too small)");
        }
        let hdr_len = u64::from_le_bytes(raw[0..8].try_into()?) as usize;
        let data_start = 8usize
            .checked_add(hdr_len)
            .context("overflow in safetensors header length")?;
        if data_start > raw.len() {
            bail!("corrupt model.safetensors (header exceeds file size)");
        }
        let hdr: serde_json::Value = serde_json::from_slice(&raw[8..data_start])
            .context("invalid safetensors JSON header")?;
        let emb_meta = hdr
            .get("embeddings")
            .context("safetensors missing `embeddings` tensor")?;
        let dtype = emb_meta
            .get("dtype")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if dtype != "F32" {
            bail!("unsupported embeddings dtype '{dtype}' (expected F32)");
        }
        let shape = emb_meta
            .get("shape")
            .and_then(|v| v.as_array())
            .context("embeddings tensor missing shape")?;
        if shape.len() != 2 {
            bail!("expected 2D embeddings tensor");
        }
        let vocab_size = shape[0].as_u64().context("invalid vocab_size")? as usize;
        let dims = shape[1].as_u64().context("invalid dims")? as usize;
        let offsets = emb_meta
            .get("data_offsets")
            .and_then(|v| v.as_array())
            .context("embeddings tensor missing data_offsets")?;
        let off_start = offsets[0].as_u64().context("invalid start offset")? as usize;
        let off_end = offsets[1].as_u64().context("invalid end offset")? as usize;

        let slice = raw
            .get(data_start + off_start..data_start + off_end)
            .context("safetensors data_offsets out of bounds")?;
        let expected_bytes = vocab_size * dims * 4;
        if slice.len() != expected_bytes {
            bail!(
                "embeddings byte length mismatch: got {}, expected {expected_bytes}",
                slice.len()
            );
        }

        let mut weights = Vec::with_capacity(vocab_size * dims);
        for chunk in slice.chunks_exact(4) {
            weights.push(f32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
        }

        Ok(Self {
            model_id: model_id.to_string(),
            vocab,
            subword_prefix,
            unk_id,
            dims,
            vocab_size,
            weights,
        })
    }

    pub fn dims(&self) -> usize {
        self.dims
    }

    /// Greedy longest-match WordPiece tokenization for lowercase/code-tokenized text.
    fn tokenize_ids(&self, text: &str) -> Vec<usize> {
        let mut ids = Vec::new();
        for raw_word in text.split(|c: char| !c.is_alphanumeric()) {
            if raw_word.is_empty() {
                continue;
            }
            let lower = raw_word.to_ascii_lowercase();
            if let Some(&id) = self.vocab.get(&lower) {
                ids.push(id);
                continue;
            }
            // Greedy longest-match WordPiece splitting
            let chars: Vec<char> = lower.chars().collect();
            let mut start = 0usize;
            let mut word_ids = Vec::new();
            let mut matched_all = true;
            while start < chars.len() {
                let mut end = chars.len();
                let mut found = None;
                while end > start {
                    let piece: String = chars[start..end].iter().collect();
                    let candidate = if start == 0 {
                        piece
                    } else {
                        format!("{}{piece}", self.subword_prefix)
                    };
                    if let Some(&id) = self.vocab.get(&candidate) {
                        found = Some((id, end));
                        break;
                    }
                    end -= 1;
                }
                if let Some((id, next_start)) = found {
                    word_ids.push(id);
                    start = next_start;
                } else {
                    matched_all = false;
                    break;
                }
            }
            if matched_all {
                ids.extend(word_ids);
            } else if let Some(u) = self.unk_id {
                ids.push(u);
            }
        }
        ids
    }

    pub fn embed_one(&self, text: &str) -> Vec<f32> {
        let ids = self.tokenize_ids(text);
        let mut acc = vec![0.0f32; self.dims];
        let mut count = 0usize;
        for id in ids {
            if id < self.vocab_size {
                let base = id * self.dims;
                let row = &self.weights[base..base + self.dims];
                for (a, &w) in acc.iter_mut().zip(row.iter()) {
                    *a += w;
                }
                count += 1;
            }
        }
        if count > 0 {
            let inv = 1.0 / count as f32;
            for a in &mut acc {
                *a *= inv;
            }
            l2_normalize(&mut acc);
        }
        acc
    }

    pub fn embed_batch(&self, texts: &[String]) -> Vec<Vec<f32>> {
        texts.iter().map(|t| self.embed_one(t)).collect()
    }
}

pub fn dir_size_bytes(dir: &Path) -> u64 {
    let Ok(rd) = fs::read_dir(dir) else {
        return 0;
    };
    let mut total = 0u64;
    for entry in rd.flatten() {
        let p = entry.path();
        if p.is_dir() {
            total += dir_size_bytes(&p);
        } else if let Ok(m) = entry.metadata() {
            total += m.len();
        }
    }
    total
}

/// Saves a tiny synthetic safetensors+tokenizer pair (used in unit tests).
#[cfg(test)]
fn write_synthetic_model(dir: &Path) {
    fs::create_dir_all(dir).unwrap();
    let tok = serde_json::json!({
        "model": {
            "type": "WordPiece",
            "continuing_subword_prefix": "##",
            "vocab": {
                "[UNK]": 0,
                "grass": 1,
                "foliage": 2,
                "vehicle": 3,
                "##bend": 4
            }
        }
    });
    atomic_write(&dir.join("tokenizer.json"), tok.to_string().as_bytes()).unwrap();

    // 5 x 4 F32 matrix where "grass" and "foliage" point in nearly identical directions
    let rows: [[f32; 4]; 5] = [
        [0.0, 0.0, 0.0, 1.0],
        [0.95, 0.30, 0.0, 0.0],
        [0.92, 0.38, 0.0, 0.0],
        [0.0, 0.0, 1.0, 0.0],
        [0.85, 0.50, 0.0, 0.0],
    ];
    let mut tensor_bytes = Vec::new();
    for r in rows {
        for f in r {
            tensor_bytes.extend_from_slice(&f.to_le_bytes());
        }
    }
    let hdr = serde_json::json!({
        "embeddings": {
            "dtype": "F32",
            "shape": [5, 4],
            "data_offsets": [0, tensor_bytes.len()]
        }
    })
    .to_string();
    let mut file_bytes = Vec::new();
    file_bytes.extend_from_slice(&(hdr.len() as u64).to_le_bytes());
    file_bytes.extend_from_slice(hdr.as_bytes());
    file_bytes.extend_from_slice(&tensor_bytes);
    atomic_write(&dir.join("model.safetensors"), &file_bytes).unwrap();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_hit(id: &str, name: &str, score: f64) -> SearchHit {
        SearchHit {
            id: id.into(),
            kind: "file".into(),
            name: name.into(),
            path: format!("src/{name}"),
            start_line: 1,
            end_line: 10,
            signature: String::new(),
            score,
            subsystem: "src".into(),
            annotation_summary: None,
            annotation_stale: false,
        }
    }

    #[test]
    fn auto_policy_keeps_tier0_and_tier1_at_zero_downloads() {
        assert!(!should_activate_embeddings(ScaleTier::Micro, "auto"));
        assert!(!should_activate_embeddings(ScaleTier::Medium, "auto"));
        assert!(should_activate_embeddings(ScaleTier::Massive, "auto"));
        assert!(should_activate_embeddings(ScaleTier::Micro, "on"));
        assert!(!should_activate_embeddings(ScaleTier::Massive, "off"));
    }

    #[test]
    fn pure_rust_model2vec_loader_tokenizes_and_ranks_semantics() {
        let tmp = tempfile::tempdir().unwrap();
        write_synthetic_model(tmp.path());
        let emb = LocalEmbedder::load_from_dir("test-model", tmp.path()).unwrap();
        assert_eq!(emb.dims(), 4);

        let v_grass = emb.embed_one("grass");
        let v_foliage = emb.embed_one("foliagebend");
        let v_vehicle = emb.embed_one("vehicle");
        assert!(cosine_similarity(&v_grass, &v_foliage) > 0.9);
        assert!(cosine_similarity(&v_grass, &v_vehicle) < 0.1);
    }

    #[test]
    fn rrf_fusion_boosts_consensus_and_surfaces_semantic_only_hits() {
        let bm25 = vec![
            mk_hit("file:a.rs", "a.rs", 10.0),
            mk_hit("file:b.rs", "b.rs", 8.0),
        ];
        let vec_hits = vec![
            ("file:b.rs".to_string(), 0.85),
            ("file:foliage.rs".to_string(), 0.82),
        ];
        let fused = rrf_fuse_hits(
            bm25,
            &vec_hits,
            |id| {
                if id == "file:foliage.rs" {
                    Some(mk_hit("file:foliage.rs", "foliage.rs", 0.0))
                } else {
                    None
                }
            },
            5,
        );
        assert_eq!(fused[0].id, "file:b.rs");
        assert!(fused.iter().any(|h| h.id == "file:foliage.rs"));
    }
}

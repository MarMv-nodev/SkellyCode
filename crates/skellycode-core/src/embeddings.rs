//! Zero-egress local CPU embeddings (Tier 2 Massive repos) + Reciprocal Rank Fusion (RRF).
//!
//! Models are NEVER downloaded silently during `search` or `index`. Users opt in explicitly via
//! `skellycode models prefetch`, which verifies immutable commit SHA + streaming SHA-256 against
//! a pinned manifest and allows only `tokenizer.json` and `*.safetensors` (no pickle/RCE formats).

use crate::fs_sec::{create_dir_all_private, harden_file_mode_private};
use crate::identity::base_cache_dir;
use crate::model::{ScaleTier, SearchHit};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex, OnceLock};

pub const DEFAULT_LOCAL_MODEL: &str = "minishlab/potion-base-8M";
pub const DEFAULT_LOCAL_MODEL_COMMIT: &str = "bf8b056651a2c21b8d2565580b8569da283cab23";
pub const RRF_K: f64 = 60.0;
const MAX_SAFETENSORS_HEADER_BYTES: usize = 10 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PinnedArtifact {
    pub filename: String,
    pub sha256: String,
    #[serde(default)]
    pub size_bytes: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PinnedModelSpec {
    pub model_id: String,
    pub commit_sha: String,
    pub artifacts: Vec<PinnedArtifact>,
}

#[derive(Debug, Clone, Default)]
pub struct ModelDownloadOptions {
    pub base_url: Option<String>,
    pub ca_bundle: Option<PathBuf>,
    pub from_dir: Option<PathBuf>,
}

pub fn builtin_pinned_models() -> Vec<PinnedModelSpec> {
    vec![PinnedModelSpec {
        model_id: DEFAULT_LOCAL_MODEL.into(),
        commit_sha: DEFAULT_LOCAL_MODEL_COMMIT.into(),
        artifacts: vec![
            PinnedArtifact {
                filename: "tokenizer.json".into(),
                sha256: "e67e803f624fb4d67dea1c730d06e1067e1b14d830e2c2202569e3ef0f70bb50".into(),
                size_bytes: Some(683_666),
            },
            PinnedArtifact {
                filename: "model.safetensors".into(),
                sha256: "f65d0f325faadc1e121c319e2faa41170d3fa07d8c89abd48ca5358d9a223de2".into(),
                size_bytes: Some(30_236_760),
            },
        ],
    }]
}

pub fn lookup_pinned_model(model_id: &str) -> Result<Option<PinnedModelSpec>> {
    if let Ok(manifest_path) = std::env::var("SKELLYCODE_MODEL_MANIFEST") {
        let trimmed = manifest_path.trim();
        if !trimmed.is_empty() {
            let raw = fs::read_to_string(trimmed)
                .with_context(|| format!("failed reading SKELLYCODE_MODEL_MANIFEST at {trimmed}"))?;
            let specs: Vec<PinnedModelSpec> = if trimmed.ends_with(".toml") {
                #[derive(Deserialize)]
                struct TomlManifest { models: Vec<PinnedModelSpec> }
                toml::from_str::<TomlManifest>(&raw)
                    .with_context(|| format!("invalid TOML model manifest at {trimmed}"))?
                    .models
            } else {
                serde_json::from_str::<Vec<PinnedModelSpec>>(&raw)
                    .with_context(|| format!("invalid JSON model manifest at {trimmed}"))?
            };
            if let Some(found) = specs.into_iter().find(|s| s.model_id == model_id) {
                return Ok(Some(found));
            }
        }
    }
    Ok(builtin_pinned_models().into_iter().find(|s| s.model_id == model_id))
}

fn env_is_truthy(key: &str) -> bool {
    std::env::var(key).ok().is_some_and(|v| {
        matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on")
    })
}

pub fn is_offline_mode() -> bool {
    env_is_truthy("SKELLYCODE_OFFLINE") || env_is_truthy("HF_HUB_OFFLINE")
}

pub fn validate_artifact_filename(name: &str) -> Result<()> {
    let t = name.trim();
    if t.is_empty() || t.contains('/') || t.contains('\\') || t.contains("..") {
        bail!("invalid model artifact filename '{name}'");
    }
    if t == "tokenizer.json" || t.ends_with(".safetensors") {
        return Ok(());
    }
    bail!("disallowed model artifact format '{name}': only tokenizer.json and *.safetensors are permitted (pickle/executable formats rejected)");
}

fn ensure_no_disallowed_model_files(dir: &Path) -> Result<()> {
    let Ok(rd) = fs::read_dir(dir) else { return Ok(()); };
    for entry in rd.flatten() {
        let fname = entry.file_name();
        let low = fname.to_string_lossy().to_ascii_lowercase();
        if [".pkl", ".pickle", ".bin", ".pt", ".pth", ".onnx", ".gguf", ".ckpt", ".joblib"]
            .iter()
            .any(|ext| low.ends_with(ext))
        {
            bail!("disallowed model file '{}' found in {} (only tokenizer.json and *.safetensors are permitted)", fname.to_string_lossy(), dir.display());
        }
    }
    Ok(())
}

pub fn sha256_file_streaming(path: &Path) -> Result<String> {
    let mut file = File::open(path).with_context(|| format!("failed opening {} for SHA-256 verification", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 { break; }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

pub fn verify_model_dir_against_spec(dir: &Path, spec: &PinnedModelSpec) -> Result<()> {
    ensure_no_disallowed_model_files(dir)?;
    for art in &spec.artifacts {
        validate_artifact_filename(&art.filename)?;
        let p = dir.join(&art.filename);
        if !p.is_file() {
            bail!("missing pinned model artifact {}", p.display());
        }
        if let Some(expected_sz) = art.size_bytes {
            let actual_sz = fs::metadata(&p)?.len();
            if actual_sz != expected_sz {
                bail!("size mismatch for {}: expected {expected_sz} bytes, got {actual_sz} bytes", p.display());
            }
        }
        let actual_sha = sha256_file_streaming(&p)?;
        let expected_sha = art.sha256.trim().to_ascii_lowercase();
        if !constant_time_eq::constant_time_eq(actual_sha.as_bytes(), expected_sha.as_bytes()) {
            bail!(
                "SHA-256 verification failed for {} (expected {}, got {})",
                p.display(), expected_sha, actual_sha
            );
        }
    }
    Ok(())
}

fn model_slug(model_id: &str) -> String {
    model_id.chars().map(|c| if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') { c } else { '_' }).collect()
}

pub fn resolve_model_dir(model_id: &str) -> Result<PathBuf> {
    if let Ok(explicit) = std::env::var("SKELLYCODE_MODEL_DIR") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed));
        }
    }
    Ok(models_cache_dir()?.join(model_slug(model_id)))
}

fn validate_model_base_url(raw: &str) -> Result<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    let low = trimmed.to_ascii_lowercase();
    if low.starts_with("https://")
        || low.starts_with("http://127.0.0.1:")
        || low.starts_with("http://127.0.0.1/")
        || low == "http://127.0.0.1"
        || low.starts_with("http://localhost:")
        || low.starts_with("http://localhost/")
        || low == "http://localhost"
        || low.starts_with("http://[::1]:")
    {
        return Ok(trimmed.to_string());
    }
    bail!("unsafe model base URL '{raw}': only https:// (or loopback http:// for local mirrors/tests) is allowed");
}

fn download_and_verify_atomic(
    url: &str, dest: &Path, expected_sha256: &str, expected_size: Option<u64>, ca_bundle: Option<&Path>,
) -> Result<()> {
    if let Some(p) = dest.parent() { create_dir_all_private(p)?; }
    let tmp = dest.with_extension("download.tmp");
    let _ = fs::remove_file(&tmp);

    let mut cmd = Command::new("curl");
    cmd.args(["-fsSL", "--retry", "2", "--max-redirs", "5", "--connect-timeout", "15", "--max-time", "300"]);
    if url.to_ascii_lowercase().starts_with("https://") {
        cmd.args(["--proto", "=https"]);
    }
    if let Some(ca) = ca_bundle {
        cmd.arg("--cacert").arg(ca);
    }
    let out = cmd.arg("-o").arg(&tmp).arg(url)
        .output().context("failed to execute `curl` to download embedding model")?;
    if !out.status.success() {
        let _ = fs::remove_file(&tmp);
        bail!("failed downloading {url}: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    if let Some(exp_sz) = expected_size {
        let got_sz = fs::metadata(&tmp).map(|m| m.len()).unwrap_or(0);
        if got_sz != exp_sz {
            let _ = fs::remove_file(&tmp);
            bail!("downloaded size mismatch for {url}: expected {exp_sz} bytes, got {got_sz} bytes");
        }
    }
    let got_sha = match sha256_file_streaming(&tmp) {
        Ok(s) => s,
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
    };
    let exp_sha = expected_sha256.trim().to_ascii_lowercase();
    if !constant_time_eq::constant_time_eq(got_sha.as_bytes(), exp_sha.as_bytes()) {
        let _ = fs::remove_file(&tmp);
        bail!("SHA-256 verification failed for {url}: expected {exp_sha}, got {got_sha}");
    }
    harden_file_mode_private(&tmp);
    fs::rename(&tmp, dest)?;
    Ok(())
}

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

/// Pure-Rust Model2Vec inference engine (WordPiece tokenizer + F32 safetensors lookup table).
#[derive(Debug)]
pub struct LocalEmbedder {
    pub model_id: String, vocab: HashMap<String, usize>, subword_prefix: String,
    unk_id: Option<usize>, dims: usize, vocab_size: usize, weights: Vec<f32>,
}

impl LocalEmbedder {
    /// Zero-egress loader: loads ONLY from local cache or `SKELLYCODE_MODEL_DIR`.
    /// Never performs network requests. Returns `Ok(None)` if model artifacts are not cached locally.
    pub fn load_cached_only(model_id: &str) -> Result<Option<Self>> {
        let dir = resolve_model_dir(model_id)?;
        if !dir.join("tokenizer.json").is_file() || !dir.join("model.safetensors").is_file() {
            return Ok(None);
        }
        if let Some(spec) = lookup_pinned_model(model_id)? {
            verify_model_dir_against_spec(&dir, &spec)?;
        } else {
            ensure_no_disallowed_model_files(&dir)?;
        }
        Self::load_from_dir(model_id, &dir).map(Some)
    }

    /// Process-wide cached zero-egress loader keyed by `(resolved_model_dir, model_id)`.
    pub fn load_cached_only_cached(model_id: &str) -> Result<Option<Arc<Self>>> {
        static CACHE: OnceLock<Mutex<HashMap<(PathBuf, String), Arc<LocalEmbedder>>>> = OnceLock::new();
        let dir = resolve_model_dir(model_id)?;
        let key = (dir, model_id.to_string());
        let map = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
        if let Some(existing) = map.lock().unwrap_or_else(|e| e.into_inner()).get(&key) {
            return Ok(Some(Arc::clone(existing)));
        }
        let Some(loaded) = Self::load_cached_only(model_id)? else {
            return Ok(None);
        };
        let arc = Arc::new(loaded);
        map.lock().unwrap_or_else(|e| e.into_inner()).insert(key, Arc::clone(&arc));
        Ok(Some(arc))
    }

    /// Explicit opt-in prefetch (`skellycode models prefetch`):
    /// verifies immutable commit SHA + streaming SHA-256 against the pinned manifest,
    /// honors `SKELLYCODE_OFFLINE`/`HF_HUB_OFFLINE`, and supports private mirrors, corporate CAs, and `--from-dir`.
    pub fn prefetch(model_id: &str, opts: &ModelDownloadOptions) -> Result<Self> {
        let spec = lookup_pinned_model(model_id)?.with_context(|| {
            format!(
                "model '{model_id}' is not in the pinned cryptographic manifest. Use '{DEFAULT_LOCAL_MODEL}' or supply SKELLYCODE_MODEL_MANIFEST."
            )
        })?;
        let dir = models_cache_dir()?.join(model_slug(model_id));
        fs::create_dir_all(&dir)?;

        if let Some(ref src_dir) = opts.from_dir {
            ensure_no_disallowed_model_files(src_dir)?;
            for art in &spec.artifacts {
                validate_artifact_filename(&art.filename)?;
                let src = src_dir.join(&art.filename);
                if !src.is_file() {
                    bail!("missing required artifact {} in {}", art.filename, src_dir.display());
                }
                let dst = dir.join(&art.filename);
                let tmp = dst.with_extension("copy.tmp");
                fs::copy(&src, &tmp).with_context(|| format!("failed copying {} to cache", src.display()))?;
                let got_sha = sha256_file_streaming(&tmp)?;
                let exp_sha = art.sha256.trim().to_ascii_lowercase();
                if !constant_time_eq::constant_time_eq(got_sha.as_bytes(), exp_sha.as_bytes()) {
                    let _ = fs::remove_file(&tmp);
                    bail!("SHA-256 verification failed for {}: expected {exp_sha}, got {got_sha}", src.display());
                }
                fs::rename(&tmp, &dst)?;
            }
            verify_model_dir_against_spec(&dir, &spec)?;
            return Self::load_from_dir(model_id, &dir);
        }

        if is_offline_mode() {
            bail!(
                "offline mode enabled (SKELLYCODE_OFFLINE / HF_HUB_OFFLINE): refusing network download for '{model_id}'. Pre-populate {} or pass --from-dir.",
                dir.display()
            );
        }

        let env_base = std::env::var("SKELLYCODE_MODEL_BASE_URL").ok().filter(|s| !s.trim().is_empty());
        let base_raw = opts.base_url.as_deref().or(env_base.as_deref()).unwrap_or("https://huggingface.co");
        let base_url = validate_model_base_url(base_raw)?;
        let env_ca = std::env::var("SKELLYCODE_CA_BUNDLE")
            .or_else(|_| std::env::var("SSL_CERT_FILE"))
            .or_else(|_| std::env::var("CURL_CA_BUNDLE"))
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from);
        let ca_bundle = opts.ca_bundle.as_deref().or(env_ca.as_deref());

        for art in &spec.artifacts {
            validate_artifact_filename(&art.filename)?;
            let dest = dir.join(&art.filename);
            let already_valid = dest.is_file()
                && sha256_file_streaming(&dest)
                    .ok()
                    .is_some_and(|h| constant_time_eq::constant_time_eq(h.as_bytes(), art.sha256.trim().to_ascii_lowercase().as_bytes()));
            if !already_valid {
                let url = format!("{base_url}/{model_id}/resolve/{}/{}", spec.commit_sha, art.filename);
                download_and_verify_atomic(&url, &dest, &art.sha256, art.size_bytes, ca_bundle)?;
            }
        }
        verify_model_dir_against_spec(&dir, &spec)?;
        Self::load_from_dir(model_id, &dir)
    }

    pub fn load_from_dir(model_id: &str, dir: &Path) -> Result<Self> {
        ensure_no_disallowed_model_files(dir)?;
        let tok: serde_json::Value = serde_json::from_str(&fs::read_to_string(dir.join("tokenizer.json")).context("failed reading tokenizer.json")?).context("invalid tokenizer.json")?;
        let model_obj = tok.get("model").context("tokenizer.json missing `model` object")?;
        let subword_prefix = model_obj.get("continuing_subword_prefix").and_then(|v| v.as_str()).unwrap_or("##").to_string();
        let vocab_obj = model_obj.get("vocab").and_then(|v| v.as_object()).context("unsupported tokenizer.json vocab format")?;
        let vocab: HashMap<String, usize> = vocab_obj.iter().filter_map(|(k, v)| v.as_u64().map(|id| (k.clone(), id as usize))).collect();
        let unk_id = vocab.get("[UNK]").copied();

        let raw = fs::read(dir.join("model.safetensors")).context("failed reading model.safetensors")?;
        if raw.len() < 16 { bail!("corrupt model.safetensors (too small)"); }
        let hdr_len = u64::from_le_bytes(raw[0..8].try_into()?) as usize;
        if hdr_len > MAX_SAFETENSORS_HEADER_BYTES {
            bail!("corrupt model.safetensors (header exceeds 10 MiB safety limit)");
        }
        let data_start = 8usize.checked_add(hdr_len).context("safetensors header overflow")?;
        if data_start > raw.len() { bail!("corrupt model.safetensors (header exceeds file size)"); }
        let hdr: serde_json::Value = serde_json::from_slice(&raw[8..data_start]).context("invalid safetensors JSON header")?;
        let emb = hdr.get("embeddings").context("safetensors missing `embeddings` tensor")?;
        let dtype = emb.get("dtype").and_then(|v| v.as_str()).unwrap_or("");
        if dtype != "F32" { bail!("unsupported embeddings dtype '{dtype}' (expected F32)"); }
        let shape = emb.get("shape").and_then(|v| v.as_array()).filter(|a| a.len() == 2).context("expected 2D embeddings tensor")?;
        let (vocab_size, dims) = (shape[0].as_u64().context("vocab_size")? as usize, shape[1].as_u64().context("dims")? as usize);
        let offs = emb.get("data_offsets").and_then(|v| v.as_array()).context("missing data_offsets")?;
        let (s, e) = (offs[0].as_u64().context("off0")? as usize, offs[1].as_u64().context("off1")? as usize);
        let start = data_start.checked_add(s).context("safetensors start offset overflow")?;
        let end = data_start.checked_add(e).context("safetensors end offset overflow")?;
        let slice = raw.get(start..end).context("safetensors data_offsets out of bounds")?;
        let expected_len = vocab_size.checked_mul(dims).and_then(|n| n.checked_mul(4)).context("embeddings byte length overflow")?;
        if slice.len() != expected_len { bail!("embeddings byte length mismatch"); }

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

    static EMB_ENV_LOCK: Mutex<()> = Mutex::new(());

    fn make_synthetic_model_bytes() -> (Vec<u8>, Vec<u8>) {
        let tok = serde_json::json!({
            "model": {
                "type": "WordPiece",
                "continuing_subword_prefix": "##",
                "vocab": {"[UNK]": 0, "grass": 1, "foliage": 2}
            }
        })
        .to_string()
        .into_bytes();
        let rows: [[f32; 4]; 3] = [
            [0.0, 0.0, 0.0, 1.0],
            [0.95, 0.3, 0.0, 0.0],
            [0.92, 0.38, 0.0, 0.0],
        ];
        let tensor: Vec<u8> = rows.into_iter().flatten().flat_map(f32::to_le_bytes).collect();
        let hdr = serde_json::json!({
            "embeddings": {"dtype": "F32", "shape": [3, 4], "data_offsets": [0, tensor.len()]}
        })
        .to_string();
        let mut st = (hdr.len() as u64).to_le_bytes().to_vec();
        st.extend_from_slice(hdr.as_bytes());
        st.extend_from_slice(&tensor);
        (tok, st)
    }

    #[test]
    fn offline_env_flags_block_prefetch() {
        let _g = EMB_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = tempfile::tempdir().unwrap();
        unsafe {
            std::env::set_var("SKELLYCODE_CACHE_DIR", tmp.path());
            std::env::set_var("SKELLYCODE_OFFLINE", "1");
            std::env::remove_var("HF_HUB_OFFLINE");
        }
        assert!(is_offline_mode());
        let err = LocalEmbedder::prefetch(DEFAULT_LOCAL_MODEL, &ModelDownloadOptions::default()).unwrap_err();
        assert!(err.to_string().to_ascii_lowercase().contains("offline"), "got: {err}");

        unsafe {
            std::env::remove_var("SKELLYCODE_OFFLINE");
            std::env::set_var("HF_HUB_OFFLINE", "1");
        }
        assert!(is_offline_mode());
        let err2 = LocalEmbedder::prefetch(DEFAULT_LOCAL_MODEL, &ModelDownloadOptions::default()).unwrap_err();
        assert!(err2.to_string().to_ascii_lowercase().contains("offline"), "got: {err2}");

        unsafe {
            std::env::remove_var("HF_HUB_OFFLINE");
            std::env::remove_var("SKELLYCODE_CACHE_DIR");
        }
    }

    #[test]
    fn rejects_pickle_and_executable_model_formats() {
        for bad in ["model.pkl", "weights.pickle", "pytorch_model.bin", "weights.pt", "weights.pth", "model.onnx", "model.gguf", "../model.safetensors", "sub/model.safetensors"] {
            assert!(validate_artifact_filename(bad).is_err(), "should reject {bad}");
        }
        for ok in ["tokenizer.json", "model.safetensors", "weights.safetensors"] {
            assert!(validate_artifact_filename(ok).is_ok(), "should allow {ok}");
        }
    }

    #[test]
    fn prefetch_verifies_commit_sha_and_streaming_sha256_fail_closed() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let _g = EMB_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = tempfile::tempdir().unwrap();
        let (tok_bytes, st_bytes) = make_synthetic_model_bytes();

        let tok_tmp = tmp.path().join("src_tok.json");
        let st_tmp = tmp.path().join("src_model.safetensors");
        fs::write(&tok_tmp, &tok_bytes).unwrap();
        fs::write(&st_tmp, &st_bytes).unwrap();
        let tok_sha = sha256_file_streaming(&tok_tmp).unwrap();
        let st_sha = sha256_file_streaming(&st_tmp).unwrap();

        let manifest_path = tmp.path().join("manifest.json");
        let commit = "1111111111111111111111111111111111111111";
        let manifest = serde_json::json!([{
            "model_id": "org/test-model",
            "commit_sha": commit,
            "artifacts": [
                {"filename": "tokenizer.json", "sha256": tok_sha, "size_bytes": tok_bytes.len()},
                {"filename": "model.safetensors", "sha256": st_sha, "size_bytes": st_bytes.len()}
            ]
        }]);
        fs::write(&manifest_path, manifest.to_string()).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let tok_srv = tok_bytes.clone();
        let st_srv = st_bytes.clone();
        let tamper = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let tamper_c = Arc::clone(&tamper);

        let srv = std::thread::spawn(move || {
            for _ in 0..3 {
                let Ok((mut stream, _)) = listener.accept() else { break };
                let mut req_buf = [0u8; 2048];
                let n = stream.read(&mut req_buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&req_buf[..n]);
                let path = req.lines().next().and_then(|l| l.split_whitespace().nth(1)).unwrap_or("");
                let (status, body): (&str, Vec<u8>) = if path == format!("/org/test-model/resolve/{commit}/tokenizer.json") {
                    ("200 OK", tok_srv.clone())
                } else if path == format!("/org/test-model/resolve/{commit}/model.safetensors") {
                    let mut b = st_srv.clone();
                    if tamper_c.load(std::sync::atomic::Ordering::SeqCst) {
                        b[0] ^= 0xff;
                    }
                    ("200 OK", b)
                } else {
                    ("404 Not Found", b"not found".to_vec())
                };
                let hdr = format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
                let _ = stream.write_all(hdr.as_bytes());
                let _ = stream.write_all(&body);
            }
        });

        let cache_dir = tmp.path().join("cache");
        unsafe {
            std::env::set_var("SKELLYCODE_CACHE_DIR", &cache_dir);
            std::env::set_var("SKELLYCODE_MODEL_MANIFEST", &manifest_path);
            std::env::remove_var("SKELLYCODE_OFFLINE");
            std::env::remove_var("HF_HUB_OFFLINE");
        }

        let opts = ModelDownloadOptions {
            base_url: Some(format!("http://{addr}")),
            ca_bundle: None,
            from_dir: None,
        };
        // Tampered safetensors must fail closed and leave no final model.safetensors
        let err = LocalEmbedder::prefetch("org/test-model", &opts).unwrap_err();
        assert!(err.to_string().to_ascii_lowercase().contains("sha-256") || err.to_string().to_ascii_lowercase().contains("sha256"), "got: {err}");
        assert!(!cache_dir.join("models/org_test-model/model.safetensors").exists());

        // Valid bytes must succeed
        tamper.store(false, std::sync::atomic::Ordering::SeqCst);
        let emb = LocalEmbedder::prefetch("org/test-model", &opts).unwrap();
        assert_eq!(emb.dims(), 4);
        assert!(LocalEmbedder::load_cached_only("org/test-model").unwrap().is_some());

        let _ = srv.join();
        unsafe {
            std::env::remove_var("SKELLYCODE_CACHE_DIR");
            std::env::remove_var("SKELLYCODE_MODEL_MANIFEST");
        }
    }
}

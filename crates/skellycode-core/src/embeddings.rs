//! Zero-egress semantic embedding seam + Reciprocal Rank Fusion (RRF).
//!
//! No embedding weights are bundled in the binary, and models are NEVER downloaded
//! silently during `search` or `index`. The official built-in model (`SkellyEmbed`, Apache-2.0,
//! hosted on GitHub Releases) is installed explicitly via `skellycode models prefetch` (online
//! with streaming SHA-256 + size verification) or `--from-dir` (offline air-gap import).
//! Custom pinned models can also be supplied via `SKELLYCODE_MODEL_ID` + `SKELLYCODE_MODEL_MANIFEST`,
//! or by plugging a custom [`Embedder`].

use crate::fs_sec::{atomic_write_private, create_dir_all_private, harden_file_mode_private};
use crate::identity::base_cache_dir;
use crate::model::{ScaleTier, SearchHit};
use anyhow::{Context, Result, bail};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, LazyLock, Mutex, OnceLock};

pub const RRF_K: f64 = 60.0;
const MAX_SAFETENSORS_HEADER_BYTES: usize = 10 * 1024 * 1024;
const PARALLEL_EMBED_THRESHOLD: usize = 32;

/// Official built-in SkellyEmbed model release hosted on GitHub Releases (Apache-2.0).
/// Update this single block when promoting a newer verified release (e.g. v1.2).
pub const OFFICIAL_SKELLYEMBED_MODEL_ID: &str = "skellyembed/skellyembed-v1.1-256d";
const OFFICIAL_SKELLYEMBED_RELEASE_TAG: &str = "skellyembed-v1.1-256d";
const OFFICIAL_SKELLYEMBED_RELEASE_BASE_URL: &str =
    "https://github.com/MarMv-nodev/SkellyCode/releases/download";
const OFFICIAL_SKELLYEMBED_TOKENIZER_SHA256: &str =
    "adf69806e843f093b6197dfdc8ca9f57ff0d6514bfbf6cb6c1d8f309f0375cb0";
const OFFICIAL_SKELLYEMBED_TOKENIZER_SIZE_BYTES: u64 = 1_926_872;
const OFFICIAL_SKELLYEMBED_WEIGHTS_SHA256: &str =
    "f4bb3a871ac3f1d793b9dbd4fead92611ee7a1b9a15dec7d2e2cfdb842e7ddd7";
const OFFICIAL_SKELLYEMBED_WEIGHTS_SIZE_BYTES: u64 = 53_913_776;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PinnedArtifact {
    pub filename: String,
    pub sha256: String,
    #[serde(default)]
    pub size_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PinnedModelSpec {
    pub model_id: String,
    #[serde(default)]
    pub commit_sha: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download_base_url: Option<String>,
    pub artifacts: Vec<PinnedArtifact>,
}

#[derive(Debug, Clone, Default)]
pub struct ModelDownloadOptions {
    pub base_url: Option<String>,
    pub ca_bundle: Option<PathBuf>,
    pub from_dir: Option<PathBuf>,
}

/// Built-in cryptographically pinned local models (hosted on GitHub Releases, Apache-2.0).
/// Custom pinned models can also be supplied via `SKELLYCODE_MODEL_MANIFEST`.
pub fn builtin_pinned_models() -> Vec<PinnedModelSpec> {
    vec![PinnedModelSpec {
        model_id: OFFICIAL_SKELLYEMBED_MODEL_ID.to_string(),
        commit_sha: String::new(),
        download_base_url: Some(format!(
            "{OFFICIAL_SKELLYEMBED_RELEASE_BASE_URL}/{OFFICIAL_SKELLYEMBED_RELEASE_TAG}"
        )),
        artifacts: vec![
            PinnedArtifact {
                filename: "tokenizer.json".to_string(),
                sha256: OFFICIAL_SKELLYEMBED_TOKENIZER_SHA256.to_string(),
                size_bytes: Some(OFFICIAL_SKELLYEMBED_TOKENIZER_SIZE_BYTES),
                url: None,
            },
            PinnedArtifact {
                filename: "model.safetensors".to_string(),
                sha256: OFFICIAL_SKELLYEMBED_WEIGHTS_SHA256.to_string(),
                size_bytes: Some(OFFICIAL_SKELLYEMBED_WEIGHTS_SIZE_BYTES),
                url: None,
            },
        ],
    }]
}

/// Returns the first official built-in pinned model ID, if any.
pub fn default_local_model_id() -> Option<String> {
    builtin_pinned_models()
        .into_iter()
        .next()
        .map(|s| s.model_id)
}

/// Returns the explicitly configured local semantic model ID (`SKELLYCODE_MODEL_ID`), if any.
pub fn configured_local_model_id() -> Option<String> {
    std::env::var("SKELLYCODE_MODEL_ID")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Resolves the effective local embedding model ID with explicit precedence:
/// `SKELLYCODE_MODEL_ID` (env) > `config.toml` (`embeddings_model`) > built-in default (if any).
pub fn resolve_local_model_id(config_model: Option<&str>) -> Option<String> {
    if let Some(env_id) = configured_local_model_id() {
        return Some(env_id);
    }
    if let Some(cfg_id) = config_model.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(cfg_id.to_string());
    }
    default_local_model_id()
}

/// Resolves the effective embeddings activation policy with explicit precedence:
/// `SKELLYCODE_EMBEDDINGS` (env: `on` | `off` | `auto`) > `config.toml` (`embeddings`).
pub fn resolve_embeddings_policy(config_policy: &str) -> String {
    if let Ok(env_val) = std::env::var("SKELLYCODE_EMBEDDINGS") {
        let trimmed = env_val.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    config_policy.to_string()
}

pub fn lookup_pinned_model(model_id: &str) -> Result<Option<PinnedModelSpec>> {
    if let Ok(manifest_path) = std::env::var("SKELLYCODE_MODEL_MANIFEST") {
        let trimmed = manifest_path.trim();
        if !trimmed.is_empty() {
            let raw = fs::read_to_string(trimmed).with_context(|| {
                format!("failed reading SKELLYCODE_MODEL_MANIFEST at {trimmed}")
            })?;
            let specs: Vec<PinnedModelSpec> = if trimmed.ends_with(".toml") {
                #[derive(Deserialize)]
                struct TomlManifest {
                    models: Vec<PinnedModelSpec>,
                }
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
    Ok(builtin_pinned_models()
        .into_iter()
        .find(|s| s.model_id == model_id))
}

fn env_is_truthy(key: &str) -> bool {
    std::env::var(key).ok().is_some_and(|v| {
        matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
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
    bail!(
        "disallowed model artifact format '{name}': only tokenizer.json and *.safetensors are permitted (pickle/executable formats rejected)"
    );
}

fn ensure_no_disallowed_model_files(dir: &Path) -> Result<()> {
    let Ok(rd) = fs::read_dir(dir) else {
        return Ok(());
    };
    for entry in rd.flatten() {
        let p = entry.path();
        let meta = fs::symlink_metadata(&p)?;
        if meta.file_type().is_symlink() {
            bail!(
                "disallowed symlink '{}' found in model directory {}",
                entry.file_name().to_string_lossy(),
                dir.display()
            );
        }
        if !meta.is_file() {
            bail!(
                "disallowed non-file entry '{}' found in model directory {}",
                entry.file_name().to_string_lossy(),
                dir.display()
            );
        }
        let fname = entry.file_name();
        let low = fname.to_string_lossy().to_ascii_lowercase();
        let allowed = low == "tokenizer.json"
            || low == "config.json"
            || low.ends_with(".safetensors")
            || low.ends_with(".txt")
            || low.ends_with(".md");
        if !allowed {
            bail!(
                "disallowed model file '{}' found in {} (only tokenizer.json, config.json, *.safetensors, *.txt, *.md are permitted)",
                fname.to_string_lossy(),
                dir.display()
            );
        }
    }
    Ok(())
}

pub fn sha256_file_streaming(path: &Path) -> Result<String> {
    let mut file = File::open(path)
        .with_context(|| format!("failed opening {} for SHA-256 verification", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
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
                bail!(
                    "size mismatch for {}: expected {expected_sz} bytes, got {actual_sz} bytes",
                    p.display()
                );
            }
        }
        let actual_sha = sha256_file_streaming(&p)?;
        let expected_sha = art.sha256.trim().to_ascii_lowercase();
        if !constant_time_eq::constant_time_eq(actual_sha.as_bytes(), expected_sha.as_bytes()) {
            bail!(
                "SHA-256 verification failed for {} (expected {}, got {})",
                p.display(),
                expected_sha,
                actual_sha
            );
        }
    }
    Ok(())
}

fn model_slug(model_id: &str) -> String {
    model_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect()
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

fn is_strict_loopback_http_url(trimmed: &str) -> bool {
    let Some(rest) = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("HTTP://"))
    else {
        return false;
    };
    if rest.is_empty()
        || rest.contains('@')
        || rest.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return false;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('\\') {
        return false;
    }
    let (host, port_opt) = if let Some(after_open) = authority.strip_prefix('[') {
        let Some((h, tail)) = after_open.split_once(']') else {
            return false;
        };
        if tail.is_empty() {
            (h, None)
        } else if let Some(p) = tail.strip_prefix(':') {
            (h, Some(p))
        } else {
            return false;
        }
    } else if let Some((h, p)) = authority.split_once(':') {
        (h, Some(p))
    } else {
        (authority, None)
    };
    if let Some(p) = port_opt
        && (p.is_empty() || p.parse::<u16>().is_err())
    {
        return false;
    }
    matches!(
        host.to_ascii_lowercase().as_str(),
        "localhost" | "127.0.0.1" | "::1"
    )
}

fn validate_model_base_url(raw: &str) -> Result<String> {
    if raw.chars().any(|c| c.is_control()) {
        bail!(
            "unsafe model base URL '{}': control characters are not allowed",
            crate::identity::strip_url_credentials(raw)
        );
    }
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty()
        || trimmed.contains('@')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.contains('\\')
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        bail!(
            "unsafe model base URL '{}': invalid characters or userinfo",
            crate::identity::strip_url_credentials(raw)
        );
    }
    let low = trimmed.to_ascii_lowercase();
    if low.starts_with("https://") {
        let rest = &trimmed["https://".len()..];
        let authority = rest.split('/').next().unwrap_or("");
        if authority.is_empty() {
            bail!(
                "unsafe model base URL '{}': missing host",
                crate::identity::strip_url_credentials(raw)
            );
        }
        return Ok(trimmed.to_string());
    }
    if is_strict_loopback_http_url(trimmed) {
        return Ok(trimmed.to_string());
    }
    bail!(
        "unsafe model base URL '{}': only https:// (or loopback http:// for local mirrors/tests) is allowed",
        crate::identity::strip_url_credentials(raw)
    );
}

fn validate_model_id(model_id: &str) -> Result<()> {
    let valid_seg = |s: &str| {
        !s.is_empty()
            && s != "."
            && s != ".."
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    };
    let parts: Vec<&str> = model_id.split('/').collect();
    if !(1..=2).contains(&parts.len()) || !parts.iter().all(|p| valid_seg(p)) {
        bail!("invalid model_id '{model_id}'");
    }
    Ok(())
}

fn validate_commit_sha(commit_sha: &str) -> Result<()> {
    if commit_sha.len() != 40 || !commit_sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("invalid pinned commit_sha '{commit_sha}': expected 40-char hex SHA");
    }
    Ok(())
}

fn resolve_artifact_download_url(
    spec: &PinnedModelSpec,
    art: &PinnedArtifact,
    override_base_url: Option<&str>,
) -> Result<String> {
    validate_model_id(&spec.model_id)?;
    validate_artifact_filename(&art.filename)?;

    let has_direct_source = spec
        .download_base_url
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
        || art.url.as_deref().is_some_and(|s| !s.trim().is_empty());

    if let Some(raw_override) = override_base_url.filter(|s| !s.trim().is_empty()) {
        let base = validate_model_base_url(raw_override)?;
        if has_direct_source && spec.commit_sha.trim().is_empty() {
            return Ok(format!("{base}/{}", art.filename));
        }
        validate_commit_sha(&spec.commit_sha)?;
        return Ok(format!(
            "{base}/{}/resolve/{}/{}",
            spec.model_id, spec.commit_sha, art.filename
        ));
    }

    if let Some(art_url) = art.url.as_deref().filter(|s| !s.trim().is_empty()) {
        let validated = validate_model_base_url(art_url)?;
        let after_scheme = validated
            .split_once("://")
            .map(|(_, rest)| rest)
            .unwrap_or("");
        let has_path = after_scheme
            .split_once('/')
            .is_some_and(|(_, p)| !p.is_empty());
        if !has_path {
            bail!(
                "unsafe artifact URL '{}': missing artifact path",
                crate::identity::strip_url_credentials(art_url)
            );
        }
        return Ok(validated);
    }

    if let Some(spec_base) = spec
        .download_base_url
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        let base = validate_model_base_url(spec_base)?;
        return Ok(format!("{base}/{}", art.filename));
    }

    validate_commit_sha(&spec.commit_sha)?;
    Ok(format!(
        "https://huggingface.co/{}/resolve/{}/{}",
        spec.model_id, spec.commit_sha, art.filename
    ))
}

fn download_and_verify_atomic(
    url: &str,
    dest: &Path,
    expected_sha256: &str,
    expected_size: Option<u64>,
    ca_bundle: Option<&Path>,
) -> Result<()> {
    if let Some(p) = dest.parent() {
        create_dir_all_private(p)?;
    }
    let fname = dest
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("artifact");
    let tmp = dest.with_file_name(format!(".{fname}.{}.download.tmp", ulid::Ulid::generate()));
    let _ = fs::remove_file(&tmp);

    let safe_url_label = crate::identity::strip_url_credentials(url);
    let mut cmd = Command::new("curl");
    cmd.args([
        "-fsSL",
        "--retry",
        "2",
        "--connect-timeout",
        "15",
        "--max-time",
        "300",
    ]);
    if url.to_ascii_lowercase().starts_with("https://") {
        cmd.args([
            "--max-redirs",
            "5",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
        ]);
    } else {
        cmd.args(["--max-redirs", "0", "--proto", "=http"]);
    }
    if let Some(ca) = ca_bundle {
        cmd.arg("--cacert").arg(ca);
    }
    let out = cmd
        .arg("-o")
        .arg(&tmp)
        .arg("--")
        .arg(url)
        .output()
        .context("failed to execute `curl` to download embedding model")?;
    if !out.status.success() {
        let _ = fs::remove_file(&tmp);
        bail!(
            "failed downloading {safe_url_label}: {}",
            crate::redact::redact_sensitive(String::from_utf8_lossy(&out.stderr).trim())
        );
    }
    if let Some(exp_sz) = expected_size {
        let got_sz = fs::metadata(&tmp).map(|m| m.len()).unwrap_or(0);
        if got_sz != exp_sz {
            let _ = fs::remove_file(&tmp);
            bail!(
                "downloaded size mismatch for {safe_url_label}: expected {exp_sz} bytes, got {got_sz} bytes"
            );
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
        bail!(
            "SHA-256 verification failed for {safe_url_label}: expected {exp_sha}, got {got_sha}"
        );
    }
    harden_file_mode_private(&tmp);
    fs::rename(&tmp, dest)?;
    Ok(())
}

/// Evaluates whether local semantic embeddings should run for a search query.
/// - `"off"` / `"false"` / `"disabled"` / `"none"` -> never.
/// - `"on"` / `"always"` / `"true"` / `"local"` -> always (zero-egress: falls back to BM25 with prefetch hint if uncached).
/// - `"auto"` (default) -> activates on any tier when a verified model is already cached locally (zero-egress, zero noise when uncached).
pub fn should_activate_embeddings(_tier: ScaleTier, policy: &str, model_cached: bool) -> bool {
    match policy.trim().to_ascii_lowercase().as_str() {
        "off" | "false" | "disabled" | "none" => false,
        "on" | "always" | "true" | "local" => true,
        _ => model_cached,
    }
}

pub fn models_cache_dir() -> Result<PathBuf> {
    Ok(base_cache_dir()?.join("models"))
}

pub fn encode_f32_blob(vec: &[f32]) -> Vec<u8> {
    vec.iter().flat_map(|v| v.to_le_bytes()).collect()
}

pub fn decode_f32_blob(bytes: &[u8]) -> Vec<f32> {
    bytes
        .as_chunks::<4>()
        .0
        .iter()
        .map(|&c| f32::from_le_bytes(c))
        .collect()
}

fn f16_to_f32_scalar(bits: u16) -> f32 {
    let sign = ((bits & 0x8000) as u32) << 16;
    let exp = ((bits >> 10) & 0x1f) as u32;
    let frac = (bits & 0x03ff) as u32;
    let out_bits = if exp == 0 {
        if frac == 0 {
            sign
        } else {
            let mut f = frac;
            let mut e = 127u32 - 14;
            while (f & 0x0400) == 0 {
                f <<= 1;
                e -= 1;
            }
            f &= 0x03ff;
            sign | (e << 23) | (f << 13)
        }
    } else if exp == 0x1f {
        sign | 0x7f80_0000 | (frac << 13)
    } else {
        sign | ((exp + (127 - 15)) << 23) | (frac << 13)
    };
    f32::from_bits(out_bits)
}

static F16_TO_F32_LUT: LazyLock<Box<[f32; 65536]>> = LazyLock::new(|| {
    let mut lut = Vec::with_capacity(65536);
    for bits in 0..=u16::MAX {
        lut.push(f16_to_f32_scalar(bits));
    }
    lut.into_boxed_slice()
        .try_into()
        .expect("F16 LUT has exactly 65536 entries")
});

/// Pure-Rust IEEE-754 half-precision (`f16`) to `f32` converter (normal, subnormal, zero, Inf/NaN).
#[inline]
pub fn f16_to_f32(bits: u16) -> f32 {
    F16_TO_F32_LUT[bits as usize]
}

pub fn decode_f16_blob(bytes: &[u8]) -> Vec<f32> {
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&c| f16_to_f32(u16::from_le_bytes(c)))
        .collect()
}

/// Symmetric absmax `f32` -> `i8` quantization (4x smaller than `f32`).
pub fn quantize_f32_to_i8(v: &[f32]) -> (Vec<i8>, f32) {
    let max_abs = v.iter().copied().map(f32::abs).fold(0.0f32, f32::max);
    if max_abs <= 1e-12 {
        return (vec![0i8; v.len()], 0.0);
    }
    let scale = max_abs / 127.0;
    let inv = 1.0 / scale;
    let codes = v
        .iter()
        .map(|&x| (x * inv).round().clamp(-127.0, 127.0) as i8)
        .collect();
    (codes, scale)
}

/// Fast SIMD-friendly dot product between an L2-normalized `f32` query and a quantized `i8` vector.
#[inline]
pub fn dot_f32_i8(q: &[f32], qv: &[i8], scale: f32) -> f32 {
    if q.len() != qv.len() || scale <= 0.0 || !scale.is_finite() {
        return 0.0;
    }
    let mut acc = [0.0f32; 8];
    let (q_chunks, q_rem) = q.as_chunks::<8>();
    let (v_chunks, v_rem) = qv.as_chunks::<8>();
    for (qc, vc) in q_chunks.iter().zip(v_chunks) {
        acc[0] += qc[0] * (vc[0] as f32);
        acc[1] += qc[1] * (vc[1] as f32);
        acc[2] += qc[2] * (vc[2] as f32);
        acc[3] += qc[3] * (vc[3] as f32);
        acc[4] += qc[4] * (vc[4] as f32);
        acc[5] += qc[5] * (vc[5] as f32);
        acc[6] += qc[6] * (vc[6] as f32);
        acc[7] += qc[7] * (vc[7] as f32);
    }
    let mut tail = 0.0f32;
    for (&a, &b) in q_rem.iter().zip(v_rem) {
        tail += a * (b as f32);
    }
    let sum =
        ((acc[0] + acc[1]) + (acc[2] + acc[3])) + ((acc[4] + acc[5]) + (acc[6] + acc[7])) + tail;
    sum * scale
}

/// 1-bit sign quantization packed into `u64` words (32x smaller than `f32`).
pub fn quantize_f32_to_binary(v: &[f32]) -> Vec<u64> {
    let words = v.len().div_ceil(64);
    let mut out = vec![0u64; words];
    for (i, &x) in v.iter().enumerate() {
        if x >= 0.0 {
            out[i / 64] |= 1u64 << (i % 64);
        }
    }
    out
}

/// Cosine similarity approximation from Hamming distance on 1-bit binary-quantized vectors.
pub fn binary_cosine_approx(a: &[u64], b: &[u64], dims: usize) -> f32 {
    if dims == 0 || a.len() != b.len() {
        return 0.0;
    }
    let hamming: u32 = a.iter().zip(b).map(|(&x, &y)| (x ^ y).count_ones()).sum();
    1.0 - 2.0 * (hamming as f32 / dims as f32)
}

/// Pluggable embedding backend trait (local CPU safetensors, loopback Ollama/vLLM, or custom providers).
pub trait Embedder: Send + Sync {
    fn model_id(&self) -> &str;
    fn dims(&self) -> usize;
    fn embed_one(&self, text: &str) -> Vec<f32>;
    fn embed_batch(&self, texts: &[String]) -> Vec<Vec<f32>> {
        texts.iter().map(|t| self.embed_one(t)).collect()
    }
}

/// Compact quantized `int8` sidecar vector index (`vectors.q8`, `0600`) for fast low-RAM semantic search.
#[derive(Debug, Clone)]
pub struct QuantizedVectorEntry {
    pub entity_id: String,
    pub path: String,
    pub is_test: bool,
    pub scale: f32,
}

#[derive(Debug, Clone)]
pub struct QuantizedVectorIndex {
    pub model_id: String,
    pub dims: usize,
    pub entries: Vec<QuantizedVectorEntry>,
    pub codes: Vec<i8>,
}

const Q8_MAGIC: &[u8; 4] = b"SKQ8";
const Q8_VERSION: u32 = 1;
type Q8CacheKey = (PathBuf, u128, u64);
type Q8CacheEntry = (Q8CacheKey, Arc<QuantizedVectorIndex>);

impl QuantizedVectorIndex {
    pub fn new(model_id: impl Into<String>, dims: usize) -> Self {
        Self {
            model_id: model_id.into(),
            dims,
            entries: Vec::new(),
            codes: Vec::new(),
        }
    }

    pub fn push(&mut self, entity_id: String, path: String, is_test: bool, vec: &[f32]) {
        if vec.len() != self.dims {
            return;
        }
        let (q, scale) = quantize_f32_to_i8(vec);
        self.entries.push(QuantizedVectorEntry {
            entity_id,
            path,
            is_test,
            scale,
        });
        self.codes.extend_from_slice(&q);
    }

    pub fn save_to_file(&self, path: &Path) -> Result<()> {
        let mut buf = Vec::with_capacity(64 + self.codes.len() + self.entries.len() * 48);
        buf.extend_from_slice(Q8_MAGIC);
        buf.extend_from_slice(&Q8_VERSION.to_le_bytes());
        buf.extend_from_slice(&(self.dims as u32).to_le_bytes());
        buf.extend_from_slice(&(self.entries.len() as u32).to_le_bytes());
        let mid = self.model_id.as_bytes();
        buf.extend_from_slice(&(mid.len() as u32).to_le_bytes());
        buf.extend_from_slice(mid);
        for e in &self.entries {
            let idb = e.entity_id.as_bytes();
            let pb = e.path.as_bytes();
            buf.extend_from_slice(&(idb.len() as u32).to_le_bytes());
            buf.extend_from_slice(idb);
            buf.extend_from_slice(&(pb.len() as u32).to_le_bytes());
            buf.extend_from_slice(pb);
            buf.push(u8::from(e.is_test));
            buf.extend_from_slice(&e.scale.to_le_bytes());
        }
        buf.extend(self.codes.iter().map(|&b| b as u8));
        atomic_write_private(path, &buf)?;
        Self::invalidate_cached(path);
        Ok(())
    }

    /// Reads only the header `(model_id, dims, count)` from `vectors.q8` without deserializing entries or codes.
    pub fn read_header(path: &Path) -> Result<(String, usize, usize)> {
        let mut f =
            File::open(path).with_context(|| format!("failed opening {}", path.display()))?;
        let mut hdr = [0u8; 20];
        f.read_exact(&mut hdr).context("truncated q8 header")?;
        if &hdr[0..4] != Q8_MAGIC {
            bail!("invalid quantized vector index magic");
        }
        let ver = u32::from_le_bytes(hdr[4..8].try_into()?);
        if ver != Q8_VERSION {
            bail!("unsupported quantized vector index version {ver}");
        }
        let dims = u32::from_le_bytes(hdr[8..12].try_into()?) as usize;
        let count = u32::from_le_bytes(hdr[12..16].try_into()?) as usize;
        let mid_len = u32::from_le_bytes(hdr[16..20].try_into()?) as usize;
        if mid_len > 1024 {
            bail!("q8 model_id exceeds maximum length");
        }
        let mut mid = vec![0u8; mid_len];
        f.read_exact(&mut mid).context("truncated q8 model_id")?;
        let model_id = String::from_utf8(mid).context("invalid UTF-8 in q8 model_id")?;
        Ok((model_id, dims, count))
    }

    pub fn load_from_file(path: &Path) -> Result<Self> {
        const MAX_Q8_BYTES: u64 = 512 * 1024 * 1024;
        let raw = crate::fs_sec::read_bounded_no_follow(path, MAX_Q8_BYTES)
            .with_context(|| format!("failed reading quantized vector index {}", path.display()))?;
        let mut pos = 0usize;
        let read_slice = |p: &mut usize, n: usize| -> Result<&[u8]> {
            let end = p.checked_add(n).context("q8 index offset overflow")?;
            let s = raw.get(*p..end).context("truncated q8 vector index")?;
            *p = end;
            Ok(s)
        };
        let magic = read_slice(&mut pos, 4)?;
        if magic != Q8_MAGIC {
            bail!("invalid quantized vector index magic");
        }
        let ver = u32::from_le_bytes(read_slice(&mut pos, 4)?.try_into()?);
        if ver != Q8_VERSION {
            bail!("unsupported quantized vector index version {ver}");
        }
        let dims = u32::from_le_bytes(read_slice(&mut pos, 4)?.try_into()?) as usize;
        let count = u32::from_le_bytes(read_slice(&mut pos, 4)?.try_into()?) as usize;
        let mid_len = u32::from_le_bytes(read_slice(&mut pos, 4)?.try_into()?) as usize;
        let model_id = std::str::from_utf8(read_slice(&mut pos, mid_len)?)?.to_string();

        // Guard against OOM from malicious/corrupt count header before allocating.
        let min_entry_bytes = 4 + 4 + 1 + 4 + dims;
        let remaining = raw.len().saturating_sub(pos);
        if min_entry_bytes == 0 || count > remaining / min_entry_bytes {
            bail!("corrupt q8 vector index: count {count} exceeds file size");
        }
        let mut entries = Vec::with_capacity(count);
        for _ in 0..count {
            let id_len = u32::from_le_bytes(read_slice(&mut pos, 4)?.try_into()?) as usize;
            let entity_id = std::str::from_utf8(read_slice(&mut pos, id_len)?)?.to_string();
            let p_len = u32::from_le_bytes(read_slice(&mut pos, 4)?.try_into()?) as usize;
            let e_path = std::str::from_utf8(read_slice(&mut pos, p_len)?)?.to_string();
            let is_test = read_slice(&mut pos, 1)?[0] != 0;
            let scale = f32::from_le_bytes(read_slice(&mut pos, 4)?.try_into()?);
            entries.push(QuantizedVectorEntry {
                entity_id,
                path: e_path,
                is_test,
                scale,
            });
        }
        let codes_len = count
            .checked_mul(dims)
            .context("q8 codes length overflow")?;
        let code_bytes = read_slice(&mut pos, codes_len)?;
        let codes: Vec<i8> = code_bytes.iter().map(|&b| b as i8).collect();
        Ok(Self {
            model_id,
            dims,
            entries,
            codes,
        })
    }

    fn cache() -> &'static Mutex<Vec<Q8CacheEntry>> {
        static Q8_CACHE: OnceLock<Mutex<Vec<Q8CacheEntry>>> = OnceLock::new();
        Q8_CACHE.get_or_init(|| Mutex::new(Vec::new()))
    }

    fn cache_key(path: &Path) -> Result<Q8CacheKey> {
        let meta = fs::symlink_metadata(path)?;
        if !meta.is_file() {
            bail!(
                "quantized vector index {} is not a regular file",
                path.display()
            );
        }
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        Ok((path.to_path_buf(), mtime, meta.len()))
    }

    /// Evicts any cached `vectors.q8` entry for `path` (e.g. after atomic rebuild or removal).
    pub fn invalidate_cached(path: &Path) {
        let mut guard = Self::cache().lock().unwrap_or_else(|e| e.into_inner());
        guard.retain(|(k, _)| k.0 != path);
    }

    /// Verifies that `vectors.q8` matches `(model_id, dims)` and optional `expected_count`.
    /// Uses the process-wide `(path, mtime_nanos, len)` cache when hot to avoid reopening the file.
    pub fn header_matches(
        path: &Path,
        model_id: &str,
        dims: usize,
        expected_count: Option<usize>,
    ) -> bool {
        let Ok(key) = Self::cache_key(path) else {
            return false;
        };
        {
            let guard = Self::cache().lock().unwrap_or_else(|e| e.into_inner());
            if let Some((_, idx)) = guard.iter().find(|(k, _)| k == &key) {
                return idx.model_id == model_id
                    && idx.dims == dims
                    && expected_count.is_none_or(|c| idx.entries.len() == c);
            }
        }
        Self::read_header(path).ok().is_some_and(|(mid, d, count)| {
            mid == model_id && d == dims && expected_count.is_none_or(|c| count == c)
        })
    }

    /// Process-wide cached loader keyed by `(path, mtime_nanos, len)` (bounded to 4 entries).
    pub fn load_cached(path: &Path) -> Result<Arc<Self>> {
        let key = Self::cache_key(path)?;
        let cache = Self::cache();
        {
            let guard = cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((_, idx)) = guard.iter().find(|(k, _)| k == &key) {
                return Ok(Arc::clone(idx));
            }
        }
        let loaded = Arc::new(Self::load_from_file(path)?);
        let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
        guard.retain(|(k, _)| k.0 != path);
        if guard.len() >= 4 {
            guard.remove(0);
        }
        guard.push((key, Arc::clone(&loaded)));
        Ok(loaded)
    }

    pub fn search(
        &self,
        query_vec: &[f32],
        scope: Option<&str>,
        wants_tests: bool,
        limit: usize,
    ) -> Vec<(String, f32)> {
        if query_vec.len() != self.dims || self.dims == 0 || limit == 0 {
            return Vec::new();
        }
        let mut q = query_vec.to_vec();
        l2_normalize(&mut q);
        let scope_norm = scope.map(|s| s.trim_start_matches("./").trim_end_matches('/'));
        let mut top: Vec<(usize, f32)> = Vec::with_capacity(limit + 1);
        for (i, e) in self.entries.iter().enumerate() {
            if let Some(pref) = scope_norm
                && !pref.is_empty()
                && e.path != pref
                && !(e.path.starts_with(pref) && e.path.as_bytes().get(pref.len()) == Some(&b'/'))
            {
                continue;
            }
            let slice = &self.codes[i * self.dims..(i + 1) * self.dims];
            let mut sim = dot_f32_i8(&q, slice, e.scale);
            if !wants_tests && e.is_test {
                sim *= 0.35;
            }
            if sim > 0.08 {
                if top.len() < limit {
                    top.push((i, sim));
                    if top.len() == limit {
                        top.sort_by(|a, b| b.1.total_cmp(&a.1));
                    }
                } else if sim > top[limit - 1].1 {
                    top[limit - 1] = (i, sim);
                    let mut j = limit - 1;
                    while j > 0 && top[j].1 > top[j - 1].1 {
                        top.swap(j, j - 1);
                        j -= 1;
                    }
                }
            }
        }
        if top.len() < limit {
            top.sort_by(|a, b| b.1.total_cmp(&a.1));
        }
        top.into_iter()
            .map(|(i, sim)| (self.entries[i].entity_id.clone(), sim))
            .collect()
    }
}

pub fn l2_normalize(vec: &mut [f32]) {
    let norm = vec.iter().map(|v| v * v).sum::<f32>().sqrt();
    if norm > 1e-12 {
        for v in vec {
            *v /= norm;
        }
    }
}

pub fn cosine_similarity(a: &[f32], b: &[f32]) -> f32 {
    if a.len() != b.len() || a.is_empty() {
        return 0.0;
    }
    let (mut dot, mut na, mut nb) = (0.0f32, 0.0f32, 0.0f32);
    for (&x, &y) in a.iter().zip(b) {
        dot += x * y;
        na += x * x;
        nb += y * y;
    }
    let denom = na.sqrt() * nb.sqrt();
    if denom > 1e-12 { dot / denom } else { 0.0 }
}

/// Zero-allocation cosine similarity directly over little-endian `f32` SQLite BLOBs.
pub fn cosine_similarity_le_bytes(a: &[f32], blob: &[u8]) -> f32 {
    if blob.len() != a.len() * 4 || a.is_empty() {
        return 0.0;
    }
    let (mut dot, mut na, mut nb) = (0.0f32, 0.0f32, 0.0f32);
    for (&x, &chunk) in a.iter().zip(blob.as_chunks::<4>().0.iter()) {
        let y = f32::from_le_bytes(chunk);
        dot += x * y;
        na += x * x;
        nb += y * y;
    }
    let denom = na.sqrt() * nb.sqrt();
    if denom > 1e-12 { dot / denom } else { 0.0 }
}

pub fn rrf_fuse_hits(
    bm25_hits: Vec<SearchHit>,
    vec_ranked: &[(String, f32)],
    batch_lookup: impl FnOnce(&[String]) -> HashMap<String, SearchHit>,
    limit: usize,
) -> Vec<SearchHit> {
    let (mut scores, mut map) = (
        HashMap::<String, f64>::new(),
        HashMap::<String, SearchHit>::new(),
    );
    for (r, hit) in bm25_hits.into_iter().enumerate() {
        *scores.entry(hit.id.clone()).or_default() += 1.0 / (RRF_K + r as f64 + 1.0);
        map.insert(hit.id.clone(), hit);
    }
    let mut missing: Vec<String> = Vec::new();
    let mut seen_missing = std::collections::HashSet::<&str>::new();
    for (r, (id, sim)) in vec_ranked.iter().enumerate() {
        if *sim <= 0.08 {
            continue;
        }
        *scores.entry(id.clone()).or_default() += 1.0 / (RRF_K + r as f64 + 1.0);
        if !map.contains_key(id) && seen_missing.insert(id.as_str()) {
            missing.push(id.clone());
        }
    }
    if !missing.is_empty() {
        for (id, h) in batch_lookup(&missing) {
            map.entry(id).or_insert(h);
        }
    }
    let mut fused: Vec<SearchHit> = map
        .into_values()
        .map(|mut h| {
            h.score = scores[&h.id];
            h
        })
        .collect();
    fused.sort_by(|a, b| b.score.total_cmp(&a.score).then_with(|| a.id.cmp(&b.id)));
    fused.truncate(limit);
    fused
}

#[derive(Debug)]
enum WeightStorage {
    F32(Vec<f32>),
    F16(Vec<u16>),
}

/// Pure-Rust static safetensors embedding engine (WordPiece tokenizer + F32/F16 lookup table).
#[derive(Debug)]
pub struct LocalEmbedder {
    pub model_id: String,
    vocab: HashMap<String, usize>,
    subword_prefix: String,
    unk_id: Option<usize>,
    dims: usize,
    vocab_size: usize,
    weights: WeightStorage,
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

    /// Process-wide cached zero-egress loader keyed by `(resolved_model_dir, model_id)` (bounded to 2 models).
    pub fn load_cached_only_cached(model_id: &str) -> Result<Option<Arc<Self>>> {
        type EmbedderCache = Mutex<Vec<((PathBuf, String), Arc<LocalEmbedder>)>>;
        static CACHE: OnceLock<EmbedderCache> = OnceLock::new();
        let dir = resolve_model_dir(model_id)?;
        let key = (dir, model_id.to_string());
        let cache = CACHE.get_or_init(|| Mutex::new(Vec::new()));
        if let Some((_, existing)) = cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .find(|(k, _)| k == &key)
        {
            return Ok(Some(Arc::clone(existing)));
        }
        let Some(loaded) = Self::load_cached_only(model_id)? else {
            return Ok(None);
        };
        let arc = Arc::new(loaded);
        let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() >= 2 {
            guard.remove(0);
        }
        guard.push((key, Arc::clone(&arc)));
        Ok(Some(arc))
    }

    /// Explicit opt-in prefetch (`skellycode models prefetch`):
    /// verifies immutable commit SHA + streaming SHA-256 against the pinned manifest,
    /// honors `SKELLYCODE_OFFLINE`/`HF_HUB_OFFLINE`, and supports private mirrors, custom CA bundles, and `--from-dir`.
    pub fn prefetch(model_id: &str, opts: &ModelDownloadOptions) -> Result<Self> {
        let spec = lookup_pinned_model(model_id)?.with_context(|| {
            format!(
                "model '{model_id}' is not in the pinned cryptographic manifest. Supply SKELLYCODE_MODEL_MANIFEST with pinned commit SHA and SHA-256 digests."
            )
        })?;
        let dir = models_cache_dir()?.join(model_slug(model_id));
        create_dir_all_private(&dir)?;

        if let Some(ref src_dir) = opts.from_dir {
            ensure_no_disallowed_model_files(src_dir)?;
            for art in &spec.artifacts {
                validate_artifact_filename(&art.filename)?;
                let src = src_dir.join(&art.filename);
                if !src.is_file() {
                    bail!(
                        "missing required artifact {} in {}",
                        art.filename,
                        src_dir.display()
                    );
                }
                let dst = dir.join(&art.filename);
                let tmp = dst.with_extension("copy.tmp");
                fs::copy(&src, &tmp)
                    .with_context(|| format!("failed copying {} to cache", src.display()))?;
                if let Some(exp_sz) = art.size_bytes {
                    let got_sz = fs::metadata(&tmp).map(|m| m.len()).unwrap_or(0);
                    if got_sz != exp_sz {
                        let _ = fs::remove_file(&tmp);
                        bail!(
                            "size mismatch for {}: expected {exp_sz} bytes, got {got_sz} bytes",
                            src.display()
                        );
                    }
                }
                let got_sha = sha256_file_streaming(&tmp)?;
                let exp_sha = art.sha256.trim().to_ascii_lowercase();
                if !constant_time_eq::constant_time_eq(got_sha.as_bytes(), exp_sha.as_bytes()) {
                    let _ = fs::remove_file(&tmp);
                    bail!(
                        "SHA-256 verification failed for {}: expected {exp_sha}, got {got_sha}",
                        src.display()
                    );
                }
                harden_file_mode_private(&tmp);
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

        let env_base = std::env::var("SKELLYCODE_MODEL_BASE_URL")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let override_base = opts
            .base_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or(env_base.as_deref());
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
            let size_ok = art
                .size_bytes
                .is_none_or(|exp| fs::metadata(&dest).ok().is_some_and(|m| m.len() == exp));
            let already_valid = dest.is_file()
                && size_ok
                && sha256_file_streaming(&dest).ok().is_some_and(|h| {
                    constant_time_eq::constant_time_eq(
                        h.as_bytes(),
                        art.sha256.trim().to_ascii_lowercase().as_bytes(),
                    )
                });
            if !already_valid {
                let url = resolve_artifact_download_url(&spec, art, override_base)?;
                download_and_verify_atomic(&url, &dest, &art.sha256, art.size_bytes, ca_bundle)?;
            }
        }
        verify_model_dir_against_spec(&dir, &spec)?;
        Self::load_from_dir(model_id, &dir)
    }

    pub fn load_from_dir(model_id: &str, dir: &Path) -> Result<Self> {
        use std::io::{Seek, SeekFrom};
        const MAX_TOKENIZER_BYTES: u64 = 64 * 1024 * 1024;
        const MAX_SAFETENSORS_BYTES: u64 = 2 * 1024 * 1024 * 1024;
        ensure_no_disallowed_model_files(dir)?;
        let tok_raw = crate::fs_sec::read_to_string_bounded_no_follow(
            &dir.join("tokenizer.json"),
            MAX_TOKENIZER_BYTES,
        )
        .context("failed reading tokenizer.json")?;
        let tok: serde_json::Value =
            serde_json::from_str(&tok_raw).context("invalid tokenizer.json")?;
        let model_obj = tok
            .get("model")
            .context("tokenizer.json missing `model` object")?;
        let subword_prefix = model_obj
            .get("continuing_subword_prefix")
            .and_then(|v| v.as_str())
            .unwrap_or("##")
            .to_string();
        let vocab_obj = model_obj
            .get("vocab")
            .and_then(|v| v.as_object())
            .context("unsupported tokenizer.json vocab format")?;
        let vocab: HashMap<String, usize> = vocab_obj
            .iter()
            .filter_map(|(k, v)| v.as_u64().map(|id| (k.clone(), id as usize)))
            .collect();
        let unk_id = vocab.get("[UNK]").copied();

        let st_path = dir.join("model.safetensors");
        let mut st_file = File::open(&st_path).context("failed opening model.safetensors")?;
        let file_len = st_file
            .metadata()
            .context("failed stating model.safetensors")?
            .len();
        if file_len < 16 {
            bail!("corrupt model.safetensors (too small)");
        }
        if file_len > MAX_SAFETENSORS_BYTES {
            bail!("model.safetensors exceeds 2 GiB safety limit");
        }
        let mut hdr_len_bytes = [0u8; 8];
        st_file
            .read_exact(&mut hdr_len_bytes)
            .context("failed reading safetensors header length")?;
        let hdr_len_u64 = u64::from_le_bytes(hdr_len_bytes);
        if hdr_len_u64 > MAX_SAFETENSORS_HEADER_BYTES as u64 {
            bail!("corrupt model.safetensors (header exceeds 10 MiB safety limit)");
        }
        let hdr_len = usize::try_from(hdr_len_u64).context("safetensors header length overflow")?;
        let data_start = 8u64
            .checked_add(hdr_len_u64)
            .context("safetensors header overflow")?;
        if data_start > file_len {
            bail!("corrupt model.safetensors (header exceeds file size)");
        }
        let mut hdr_buf = vec![0u8; hdr_len];
        st_file
            .read_exact(&mut hdr_buf)
            .context("failed reading safetensors header")?;
        let hdr: serde_json::Value =
            serde_json::from_slice(&hdr_buf).context("invalid safetensors JSON header")?;
        let emb = hdr
            .get("embeddings")
            .context("safetensors missing `embeddings` tensor")?;
        let dtype = emb.get("dtype").and_then(|v| v.as_str()).unwrap_or("");
        let elem_bytes: usize = match dtype {
            "F32" => 4,
            "F16" => 2,
            other => bail!("unsupported embeddings dtype '{other}' (expected F32 or F16)"),
        };
        let shape = emb
            .get("shape")
            .and_then(|v| v.as_array())
            .filter(|a| a.len() == 2)
            .context("expected 2D embeddings tensor")?;
        let (vocab_size, dims) = (
            shape[0].as_u64().context("vocab_size")? as usize,
            shape[1].as_u64().context("dims")? as usize,
        );
        if vocab_size == 0 || dims == 0 {
            bail!("invalid embeddings tensor shape [{vocab_size}, {dims}]");
        }
        let offs = emb
            .get("data_offsets")
            .and_then(|v| v.as_array())
            .filter(|a| a.len() == 2)
            .context("missing or invalid data_offsets")?;
        let (s, e) = (
            offs[0].as_u64().context("off0")?,
            offs[1].as_u64().context("off1")?,
        );
        if e < s {
            bail!("invalid safetensors data_offsets (end < start)");
        }
        let start = data_start
            .checked_add(s)
            .context("safetensors start offset overflow")?;
        let end = data_start
            .checked_add(e)
            .context("safetensors end offset overflow")?;
        if end > file_len {
            bail!("safetensors data_offsets out of bounds");
        }
        let expected_len = vocab_size
            .checked_mul(dims)
            .and_then(|n| n.checked_mul(elem_bytes))
            .context("embeddings byte length overflow")?;
        if (end - start) != expected_len as u64 {
            bail!("embeddings byte length mismatch");
        }
        st_file
            .seek(SeekFrom::Start(start))
            .context("failed seeking to embeddings tensor")?;
        let mut tensor_bytes = vec![0u8; expected_len];
        st_file
            .read_exact(&mut tensor_bytes)
            .context("failed reading embeddings tensor")?;
        let weights = if dtype == "F16" {
            let u16s: Vec<u16> = tensor_bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&c| u16::from_le_bytes(c))
                .collect();
            WeightStorage::F16(u16s)
        } else {
            WeightStorage::F32(decode_f32_blob(&tensor_bytes))
        };

        Ok(Self {
            model_id: model_id.into(),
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

    fn tokenize_word(&self, lower: &str) -> Option<Vec<usize>> {
        if let Some(&id) = self.vocab.get(lower) {
            return Some(vec![id]);
        }
        let boundaries: Vec<usize> = lower
            .char_indices()
            .map(|(i, _)| i)
            .chain(std::iter::once(lower.len()))
            .collect();
        let n_chars = boundaries.len() - 1;
        let (mut start, mut word_ids) = (0usize, Vec::new());
        let mut cand = String::with_capacity(self.subword_prefix.len() + lower.len());
        while start < n_chars {
            let mut matched = None;
            for end in (start + 1..=n_chars).rev() {
                let piece = &lower[boundaries[start]..boundaries[end]];
                let key: &str = if start == 0 {
                    piece
                } else {
                    cand.clear();
                    cand.push_str(&self.subword_prefix);
                    cand.push_str(piece);
                    &cand
                };
                if let Some(&id) = self.vocab.get(key) {
                    matched = Some((id, end));
                    break;
                }
            }
            if let Some((id, next)) = matched {
                word_ids.push(id);
                start = next;
            } else {
                return None;
            }
        }
        Some(word_ids)
    }

    fn tokenize_ids(&self, text: &str) -> Vec<usize> {
        let mut ids = Vec::new();
        for w in text
            .split(|c: char| !c.is_alphanumeric())
            .filter(|w| !w.is_empty())
        {
            let lower = w.to_lowercase();
            if let Some(word_ids) = self.tokenize_word(&lower) {
                ids.extend(word_ids);
            } else if !lower.is_ascii() {
                let folded: String = lower.chars().map(fold_latin_diacritic).collect();
                if folded != lower
                    && let Some(word_ids) = self.tokenize_word(&folded)
                {
                    ids.extend(word_ids);
                } else if let Some(u) = self.unk_id {
                    ids.push(u);
                }
            } else if let Some(u) = self.unk_id {
                ids.push(u);
            }
        }
        ids
    }

    pub fn embed_one(&self, text: &str) -> Vec<f32> {
        let mut acc = vec![0.0f32; self.dims];
        let ids = self.tokenize_ids(text);
        if ids.is_empty() {
            return acc;
        }
        let mut count = 0usize;
        match &self.weights {
            WeightStorage::F32(w) => {
                for id in ids {
                    if id < self.vocab_size {
                        let row_start = id * self.dims;
                        let row_end = row_start + self.dims;
                        for (a, &val) in acc.iter_mut().zip(&w[row_start..row_end]) {
                            *a += val;
                        }
                        count += 1;
                    }
                }
            }
            WeightStorage::F16(w) => {
                let lut = &*F16_TO_F32_LUT;
                for id in ids {
                    if id < self.vocab_size {
                        let row_start = id * self.dims;
                        let row_end = row_start + self.dims;
                        for (a, &bits) in acc.iter_mut().zip(&w[row_start..row_end]) {
                            *a += lut[bits as usize];
                        }
                        count += 1;
                    }
                }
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
        if texts.len() < PARALLEL_EMBED_THRESHOLD {
            texts.iter().map(|t| self.embed_one(t)).collect()
        } else {
            texts.par_iter().map(|t| self.embed_one(t)).collect()
        }
    }
}

impl Embedder for LocalEmbedder {
    fn model_id(&self) -> &str {
        &self.model_id
    }
    fn dims(&self) -> usize {
        self.dims
    }
    fn embed_one(&self, text: &str) -> Vec<f32> {
        LocalEmbedder::embed_one(self, text)
    }
    fn embed_batch(&self, texts: &[String]) -> Vec<Vec<f32>> {
        LocalEmbedder::embed_batch(self, texts)
    }
}

#[inline]
fn fold_latin_diacritic(c: char) -> char {
    match c {
        'á' | 'à' | 'â' | 'ä' | 'ã' | 'å' => 'a',
        'é' | 'è' | 'ê' | 'ë' => 'e',
        'í' | 'ì' | 'î' | 'ï' => 'i',
        'ó' | 'ò' | 'ô' | 'ö' | 'õ' => 'o',
        'ú' | 'ù' | 'û' | 'ü' => 'u',
        'ñ' => 'n',
        'ç' => 'c',
        'ý' | 'ÿ' => 'y',
        _ => c,
    }
}

pub fn dir_size_bytes(dir: &Path) -> u64 {
    let Ok(rd) = fs::read_dir(dir) else {
        return 0;
    };
    rd.flatten()
        .map(|e| {
            let p = e.path();
            if p.is_dir() {
                dir_size_bytes(&p)
            } else {
                e.metadata().map(|m| m.len()).unwrap_or(0)
            }
        })
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs_sec::atomic_write;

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
    fn auto_policy_activates_any_tier_only_when_cached_and_respects_on_off() {
        for tier in [ScaleTier::Micro, ScaleTier::Medium, ScaleTier::Massive] {
            assert!(!should_activate_embeddings(tier, "auto", false));
            assert!(should_activate_embeddings(tier, "auto", true));
            assert!(should_activate_embeddings(tier, "on", false));
            assert!(should_activate_embeddings(tier, "on", true));
            assert!(!should_activate_embeddings(tier, "off", false));
            assert!(!should_activate_embeddings(tier, "off", true));
        }
    }

    #[test]
    fn pure_rust_safetensors_loader_tokenizes_and_ranks_semantics() {
        let tmp = tempfile::tempdir().unwrap();
        let tok = serde_json::json!({"model":{"type":"WordPiece","continuing_subword_prefix":"##","vocab":{"[UNK]":0,"grass":1,"foliage":2,"vehicle":3,"##bend":4}}});
        atomic_write(
            &tmp.path().join("tokenizer.json"),
            tok.to_string().as_bytes(),
            false,
        )
        .unwrap();
        let rows: [[f32; 4]; 5] = [
            [0., 0., 0., 1.],
            [0.95, 0.3, 0., 0.],
            [0.92, 0.38, 0., 0.],
            [0., 0., 1., 0.],
            [0.85, 0.5, 0., 0.],
        ];
        let tensor: Vec<u8> = rows
            .into_iter()
            .flatten()
            .flat_map(f32::to_le_bytes)
            .collect();
        let hdr = serde_json::json!({"embeddings":{"dtype":"F32","shape":[5,4],"data_offsets":[0,tensor.len()]}}).to_string();
        let mut bytes = (hdr.len() as u64).to_le_bytes().to_vec();
        bytes.extend_from_slice(hdr.as_bytes());
        bytes.extend_from_slice(&tensor);
        atomic_write(&tmp.path().join("model.safetensors"), &bytes, false).unwrap();

        let emb = LocalEmbedder::load_from_dir("test-model", tmp.path()).unwrap();
        assert_eq!(emb.dims(), 4);
        assert!(cosine_similarity(&emb.embed_one("grass"), &emb.embed_one("foliagebend")) > 0.9);
        assert!(cosine_similarity(&emb.embed_one("grass"), &emb.embed_one("vehicle")) < 0.1);
    }

    #[test]
    fn rrf_fusion_boosts_consensus_and_surfaces_semantic_only_hits() {
        let fused = rrf_fuse_hits(
            vec![
                mk_hit("file:a.rs", "a.rs", 10.0),
                mk_hit("file:b.rs", "b.rs", 8.0),
            ],
            &[("file:b.rs".into(), 0.85), ("file:foliage.rs".into(), 0.82)],
            |ids| {
                ids.iter()
                    .filter(|id| *id == "file:foliage.rs")
                    .map(|id| (id.clone(), mk_hit(id, "foliage.rs", 0.0)))
                    .collect()
            },
            5,
        );
        assert_eq!(fused[0].id, "file:b.rs");
        assert!(fused.iter().any(|h| h.id == "file:foliage.rs"));
    }

    #[test]
    fn rrf_fusion_batches_lookup_once_with_deduped_missing_ids_and_skips_when_none() {
        let calls = std::cell::RefCell::new(Vec::<Vec<String>>::new());
        let fused = rrf_fuse_hits(
            vec![mk_hit("file:a.rs", "a.rs", 10.0)],
            &[
                ("file:a.rs".into(), 0.9),
                ("file:x.rs".into(), 0.8),
                ("file:x.rs".into(), 0.7),
                ("file:low.rs".into(), 0.05),
                ("file:ghost.rs".into(), 0.5),
            ],
            |ids| {
                calls.borrow_mut().push(ids.to_vec());
                ids.iter()
                    .filter(|i| *i != "file:ghost.rs")
                    .map(|i| (i.clone(), mk_hit(i, "x.rs", 0.0)))
                    .collect()
            },
            10,
        );
        assert_eq!(
            *calls.borrow(),
            vec![vec!["file:x.rs".to_string(), "file:ghost.rs".to_string()]]
        );
        let ids: Vec<_> = fused.iter().map(|h| h.id.as_str()).collect();
        assert_eq!(ids, ["file:a.rs", "file:x.rs"]);
        // a.rs: ranks bm25 0 + vec 0; x.rs: vec rank 1 + dup rank 2 (both counted, as before).
        let exp_a = 1.0 / (RRF_K + 1.0) + 1.0 / (RRF_K + 1.0);
        let exp_x = 1.0 / (RRF_K + 2.0) + 1.0 / (RRF_K + 3.0);
        assert!((fused[0].score - exp_a).abs() < 1e-12);
        assert!((fused[1].score - exp_x).abs() < 1e-12);

        let never = rrf_fuse_hits(
            vec![mk_hit("file:a.rs", "a.rs", 1.0)],
            &[("file:a.rs".into(), 0.9)],
            |_| panic!("no lookup expected when nothing is missing"),
            5,
        );
        assert_eq!(never.len(), 1);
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
        let tensor: Vec<u8> = rows
            .into_iter()
            .flatten()
            .flat_map(f32::to_le_bytes)
            .collect();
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
        let manifest_path = tmp.path().join("manifest.json");
        let manifest = serde_json::json!([{
            "model_id": "org/offline-test-model",
            "commit_sha": "2222222222222222222222222222222222222222",
            "artifacts": [
                {"filename": "tokenizer.json", "sha256": "0000000000000000000000000000000000000000000000000000000000000000"},
                {"filename": "model.safetensors", "sha256": "1111111111111111111111111111111111111111111111111111111111111111"}
            ]
        }]);
        fs::write(&manifest_path, manifest.to_string()).unwrap();
        unsafe {
            std::env::set_var("SKELLYCODE_CACHE_DIR", tmp.path());
            std::env::set_var("SKELLYCODE_MODEL_MANIFEST", &manifest_path);
            std::env::set_var("SKELLYCODE_OFFLINE", "1");
            std::env::remove_var("HF_HUB_OFFLINE");
        }
        assert!(is_offline_mode());
        let err =
            LocalEmbedder::prefetch("org/offline-test-model", &ModelDownloadOptions::default())
                .unwrap_err();
        assert!(
            err.to_string().to_ascii_lowercase().contains("offline"),
            "got: {err}"
        );

        unsafe {
            std::env::remove_var("SKELLYCODE_OFFLINE");
            std::env::set_var("HF_HUB_OFFLINE", "1");
        }
        assert!(is_offline_mode());
        let err2 =
            LocalEmbedder::prefetch("org/offline-test-model", &ModelDownloadOptions::default())
                .unwrap_err();
        assert!(
            err2.to_string().to_ascii_lowercase().contains("offline"),
            "got: {err2}"
        );

        unsafe {
            std::env::remove_var("HF_HUB_OFFLINE");
            std::env::remove_var("SKELLYCODE_MODEL_MANIFEST");
            std::env::remove_var("SKELLYCODE_CACHE_DIR");
        }
    }

    #[test]
    fn rejects_pickle_and_executable_model_formats() {
        for bad in [
            "model.pkl",
            "weights.pickle",
            "pytorch_model.bin",
            "weights.pt",
            "weights.pth",
            "model.onnx",
            "model.gguf",
            "../model.safetensors",
            "sub/model.safetensors",
        ] {
            assert!(
                validate_artifact_filename(bad).is_err(),
                "should reject {bad}"
            );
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
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let mut req_buf = [0u8; 2048];
                let n = stream.read(&mut req_buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&req_buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("");
                let (status, body): (&str, Vec<u8>) = if path
                    == format!("/org/test-model/resolve/{commit}/tokenizer.json")
                {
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
                let hdr = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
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
        assert!(
            err.to_string().to_ascii_lowercase().contains("sha-256")
                || err.to_string().to_ascii_lowercase().contains("sha256"),
            "got: {err}"
        );
        assert!(
            !cache_dir
                .join("models/org_test-model/model.safetensors")
                .exists()
        );

        // Valid bytes must succeed
        tamper.store(false, std::sync::atomic::Ordering::SeqCst);
        let emb = LocalEmbedder::prefetch("org/test-model", &opts).unwrap();
        assert_eq!(emb.dims(), 4);
        assert!(
            LocalEmbedder::load_cached_only("org/test-model")
                .unwrap()
                .is_some()
        );

        let _ = srv.join();
        unsafe {
            std::env::remove_var("SKELLYCODE_CACHE_DIR");
            std::env::remove_var("SKELLYCODE_MODEL_MANIFEST");
        }
    }

    fn f32_to_f16_bits(v: f32) -> u16 {
        let bits = v.to_bits();
        let sign = ((bits >> 16) & 0x8000) as u16;
        let exp = ((bits >> 23) & 0xff) as i32 - 127 + 15;
        let frac = ((bits >> 13) & 0x03ff) as u16;
        if exp <= 0 {
            sign
        } else if exp >= 31 {
            sign | 0x7c00
        } else {
            sign | ((exp as u16) << 10) | frac
        }
    }

    #[test]
    fn loads_f16_safetensors_and_implements_embedder_trait() {
        let tmp = tempfile::tempdir().unwrap();
        let tok = serde_json::json!({"model":{"type":"WordPiece","continuing_subword_prefix":"##","vocab":{"[UNK]":0,"grass":1,"foliage":2,"vehicle":3}}});
        atomic_write(
            &tmp.path().join("tokenizer.json"),
            tok.to_string().as_bytes(),
            false,
        )
        .unwrap();
        let rows: [[f32; 4]; 4] = [
            [0., 0., 0., 1.],
            [0.95, 0.3, 0., 0.],
            [0.92, 0.38, 0., 0.],
            [0., 0., 1., 0.],
        ];
        let tensor: Vec<u8> = rows
            .into_iter()
            .flatten()
            .flat_map(|x| f32_to_f16_bits(x).to_le_bytes())
            .collect();
        let hdr = serde_json::json!({"embeddings":{"dtype":"F16","shape":[4,4],"data_offsets":[0,tensor.len()]}}).to_string();
        let mut bytes = (hdr.len() as u64).to_le_bytes().to_vec();
        bytes.extend_from_slice(hdr.as_bytes());
        bytes.extend_from_slice(&tensor);
        atomic_write(&tmp.path().join("model.safetensors"), &bytes, false).unwrap();

        let emb = LocalEmbedder::load_from_dir("test-f16", tmp.path()).unwrap();
        let dyn_emb: &dyn Embedder = &emb;
        assert_eq!(dyn_emb.model_id(), "test-f16");
        assert_eq!(dyn_emb.dims(), 4);
        let vg = dyn_emb.embed_one("grass");
        let vf = dyn_emb.embed_one("foliage");
        let vv = dyn_emb.embed_one("vehicle");
        assert!(cosine_similarity(&vg, &vf) > 0.95);
        assert!(cosine_similarity(&vg, &vv) < 0.1);
    }

    #[test]
    fn quantized_int8_and_binary_vector_index_preserves_ranking_and_private_perms() {
        let tmp = tempfile::tempdir().unwrap();
        let v_a = [0.95f32, 0.30, 0.05, -0.05];
        let v_b = [-0.10f32, 0.05, 0.98, 0.15];
        let q = [0.94f32, 0.33, 0.02, -0.04];

        let (qa, sa) = quantize_f32_to_i8(&v_a);
        let (qb, sb) = quantize_f32_to_i8(&v_b);
        assert!(dot_f32_i8(&q, &qa, sa) > dot_f32_i8(&q, &qb, sb) + 0.5);

        let ba = quantize_f32_to_binary(&v_a);
        let bb = quantize_f32_to_binary(&v_b);
        let bq = quantize_f32_to_binary(&q);
        assert!(binary_cosine_approx(&bq, &ba, 4) > binary_cosine_approx(&bq, &bb, 4));

        let mut idx = QuantizedVectorIndex::new("mock-q8", 4);
        idx.push(
            "file:src/payments.rs".into(),
            "src/payments.rs".into(),
            false,
            &v_a,
        );
        idx.push(
            "file:src/rendering.rs".into(),
            "src/rendering.rs".into(),
            false,
            &v_b,
        );
        let p = tmp.path().join("vectors.q8");
        idx.save_to_file(&p).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "vectors.q8 must be owner-only 0600");
        }

        let loaded = QuantizedVectorIndex::load_from_file(&p).unwrap();
        let hits = loaded.search(&q, None, false, 2);
        assert_eq!(hits[0].0, "file:src/payments.rs");
    }

    #[test]
    fn resolve_local_model_id_and_embeddings_policy_env_precedence() {
        let _g = EMB_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        unsafe {
            std::env::remove_var("SKELLYCODE_MODEL_ID");
            std::env::remove_var("SKELLYCODE_EMBEDDINGS");
        }

        // Official built-in pinned model (SkellyEmbed hosted on GitHub Releases)
        let builtins = builtin_pinned_models();
        assert_eq!(builtins.len(), 1);
        assert_eq!(builtins[0].model_id, OFFICIAL_SKELLYEMBED_MODEL_ID);
        assert!(builtins[0].download_base_url.as_deref().is_some_and(|u| {
            u.starts_with("https://github.com/MarMv-nodev/SkellyCode/releases/download/")
        }));
        assert_eq!(builtins[0].artifacts.len(), 2);
        for art in &builtins[0].artifacts {
            assert_eq!(art.sha256.len(), 64);
            assert!(art.sha256.bytes().all(|b| b.is_ascii_hexdigit()));
            assert!(art.size_bytes.is_some_and(|s| s > 0));
        }
        assert_eq!(
            default_local_model_id().as_deref(),
            Some(OFFICIAL_SKELLYEMBED_MODEL_ID)
        );
        assert_eq!(
            resolve_local_model_id(None).as_deref(),
            Some(OFFICIAL_SKELLYEMBED_MODEL_ID)
        );
        assert_eq!(
            resolve_local_model_id(Some("   ")).as_deref(),
            Some(OFFICIAL_SKELLYEMBED_MODEL_ID)
        );

        // config.toml overrides built-in default
        assert_eq!(
            resolve_local_model_id(Some("org/from-config")).as_deref(),
            Some("org/from-config")
        );

        // SKELLYCODE_MODEL_ID overrides config.toml
        unsafe {
            std::env::set_var("SKELLYCODE_MODEL_ID", "org/from-env");
        }
        assert_eq!(
            resolve_local_model_id(Some("org/from-config")).as_deref(),
            Some("org/from-env")
        );
        assert_eq!(
            resolve_local_model_id(None).as_deref(),
            Some("org/from-env")
        );

        // Whitespace-only env falls through to config.toml
        unsafe {
            std::env::set_var("SKELLYCODE_MODEL_ID", "  ");
        }
        assert_eq!(
            resolve_local_model_id(Some("org/from-config")).as_deref(),
            Some("org/from-config")
        );

        // SKELLYCODE_EMBEDDINGS overrides config.toml embeddings policy
        assert_eq!(resolve_embeddings_policy("auto"), "auto");
        unsafe {
            std::env::set_var("SKELLYCODE_EMBEDDINGS", "on");
        }
        assert_eq!(resolve_embeddings_policy("auto"), "on");
        assert!(should_activate_embeddings(
            ScaleTier::Micro,
            &resolve_embeddings_policy("auto"),
            false
        ));
        unsafe {
            std::env::set_var("SKELLYCODE_EMBEDDINGS", "off");
        }
        assert_eq!(resolve_embeddings_policy("on"), "off");
        assert!(!should_activate_embeddings(
            ScaleTier::Massive,
            &resolve_embeddings_policy("on"),
            true
        ));
        unsafe {
            std::env::set_var("SKELLYCODE_EMBEDDINGS", "   ");
        }
        assert_eq!(resolve_embeddings_policy("on"), "on");

        unsafe {
            std::env::remove_var("SKELLYCODE_MODEL_ID");
            std::env::remove_var("SKELLYCODE_EMBEDDINGS");
        }
    }

    #[test]
    fn unicode_lowercase_and_oov_diacritic_fallback_preserve_spanish_parity() {
        // Part A: Vocab WITH native Spanish accented & ñ tokens (F16 parity)
        let tmp_a = tempfile::tempdir().unwrap();
        let tok_a = serde_json::json!({
            "model": {
                "type": "WordPiece",
                "continuing_subword_prefix": "##",
                "vocab": {
                    "[UNK]": 0,
                    "validación": 1,
                    "diseño": 2,
                    "ñ": 3,
                    "ano": 4,
                    "año": 5
                }
            }
        });
        atomic_write(
            &tmp_a.path().join("tokenizer.json"),
            tok_a.to_string().as_bytes(),
            false,
        )
        .unwrap();
        let rows_a: [[f32; 4]; 6] = [
            [0.0, 0.0, 0.0, 1.0],
            [0.9, 0.2, 0.1, 0.0],
            [0.8, 0.4, 0.2, 0.0],
            [0.1, 0.9, 0.3, 0.0],
            [1.0, 0.0, 0.0, 0.0],
            [0.0, 1.0, 0.0, 0.0],
        ];
        let tensor_a: Vec<u8> = rows_a
            .into_iter()
            .flatten()
            .flat_map(|x| f32_to_f16_bits(x).to_le_bytes())
            .collect();
        let hdr_a = serde_json::json!({
            "embeddings": {"dtype": "F16", "shape": [6, 4], "data_offsets": [0, tensor_a.len()]}
        })
        .to_string();
        let mut bytes_a = (hdr_a.len() as u64).to_le_bytes().to_vec();
        bytes_a.extend_from_slice(hdr_a.as_bytes());
        bytes_a.extend_from_slice(&tensor_a);
        atomic_write(&tmp_a.path().join("model.safetensors"), &bytes_a, false).unwrap();

        let emb_a = LocalEmbedder::load_from_dir("test-es-native", tmp_a.path()).unwrap();
        let v_upper = emb_a.embed_one("VALIDACIÓN DISEÑO Ñ");
        let v_lower = emb_a.embed_one("validación diseño ñ");
        assert!(cosine_similarity(&v_upper, &v_lower) > 0.9999);

        let py_ref = [0.7442084f32, 0.6201737, 0.2480695, 0.0];
        for (got, exp) in v_upper.iter().zip(py_ref.iter()) {
            assert!(
                (got - exp).abs() < 1e-3,
                "F16 parity mismatch: got {got}, expected {exp}"
            );
        }
        assert!(cosine_similarity(&v_upper, &py_ref) > 0.9999);

        // Native ñ distinction preserved when vocab has both `ano` and `año`
        let v_anio_upper = emb_a.embed_one("AÑO");
        let v_anio_lower = emb_a.embed_one("año");
        let v_ano = emb_a.embed_one("ano");
        assert!(cosine_similarity(&v_anio_upper, &v_anio_lower) > 0.9999);
        assert!(cosine_similarity(&v_anio_upper, &v_ano) < 0.01);

        // Part B: Vocab with ASCII-folded Spanish stems resolves accented OOV cleanly
        let tmp_b = tempfile::tempdir().unwrap();
        let tok_b = serde_json::json!({
            "model": {
                "type": "WordPiece",
                "continuing_subword_prefix": "##",
                "vocab": {
                    "[UNK]": 0,
                    "valida": 1,
                    "##cion": 2,
                    "diseno": 3,
                    "contras": 4,
                    "##ena": 5
                }
            }
        });
        atomic_write(
            &tmp_b.path().join("tokenizer.json"),
            tok_b.to_string().as_bytes(),
            false,
        )
        .unwrap();
        let rows_b: [[f32; 4]; 6] = [
            [0.0, 0.0, 0.0, 1.0],
            [0.9, 0.1, 0.0, 0.0],
            [0.8, 0.2, 0.0, 0.0],
            [0.1, 0.9, 0.0, 0.0],
            [0.0, 0.2, 0.9, 0.0],
            [0.0, 0.1, 0.8, 0.0],
        ];
        let tensor_b: Vec<u8> = rows_b
            .into_iter()
            .flatten()
            .flat_map(|x| f32_to_f16_bits(x).to_le_bytes())
            .collect();
        let hdr_b = serde_json::json!({
            "embeddings": {"dtype": "F16", "shape": [6, 4], "data_offsets": [0, tensor_b.len()]}
        })
        .to_string();
        let mut bytes_b = (hdr_b.len() as u64).to_le_bytes().to_vec();
        bytes_b.extend_from_slice(hdr_b.as_bytes());
        bytes_b.extend_from_slice(&tensor_b);
        atomic_write(&tmp_b.path().join("model.safetensors"), &bytes_b, false).unwrap();

        let emb_b = LocalEmbedder::load_from_dir("test-es-folded", tmp_b.path()).unwrap();
        let v_acc = emb_b.embed_one("VALIDACIÓN diseño contraseña");
        let v_ascii = emb_b.embed_one("validacion diseno contrasena");
        assert!(cosine_similarity(&v_acc, &v_ascii) > 0.9999);
        assert!(
            v_acc[3].abs() < 1e-4,
            "must not fall back to [UNK] for accented Spanish words"
        );
    }

    #[test]
    fn prefetch_from_dir_enforces_private_perms_and_sha256_fail_closed() {
        let _g = EMB_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("src_model");
        fs::create_dir_all(&src_dir).unwrap();
        let (tok_bytes, st_bytes) = make_synthetic_model_bytes();
        fs::write(src_dir.join("tokenizer.json"), &tok_bytes).unwrap();
        fs::write(src_dir.join("model.safetensors"), &st_bytes).unwrap();
        let tok_sha = sha256_file_streaming(&src_dir.join("tokenizer.json")).unwrap();
        let st_sha = sha256_file_streaming(&src_dir.join("model.safetensors")).unwrap();

        let manifest_path = tmp.path().join("manifest.json");
        let manifest = serde_json::json!([{
            "model_id": "org/local-dir-model",
            "commit_sha": "3333333333333333333333333333333333333333",
            "artifacts": [
                {"filename": "tokenizer.json", "sha256": tok_sha, "size_bytes": tok_bytes.len()},
                {"filename": "model.safetensors", "sha256": st_sha, "size_bytes": st_bytes.len()}
            ]
        }]);
        fs::write(&manifest_path, manifest.to_string()).unwrap();

        let cache_dir = tmp.path().join("cache");
        unsafe {
            std::env::set_var("SKELLYCODE_CACHE_DIR", &cache_dir);
            std::env::set_var("SKELLYCODE_MODEL_MANIFEST", &manifest_path);
            std::env::set_var("SKELLYCODE_OFFLINE", "1");
        }

        let opts = ModelDownloadOptions {
            from_dir: Some(src_dir.clone()),
            ..Default::default()
        };
        let emb = LocalEmbedder::prefetch("org/local-dir-model", &opts).unwrap();
        assert_eq!(emb.dims(), 4);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dst_dir = cache_dir.join("models/org_local-dir-model");
            let dmode = fs::metadata(&dst_dir).unwrap().permissions().mode() & 0o777;
            let fmode = fs::metadata(dst_dir.join("model.safetensors"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dmode, 0o700, "model cache dir must be 0700");
            assert_eq!(fmode, 0o600, "imported model artifact must be 0600");
        }

        // Tamper source artifact -> must fail closed
        let mut bad_st = st_bytes;
        bad_st[0] ^= 0xff;
        fs::write(src_dir.join("model.safetensors"), &bad_st).unwrap();
        assert!(LocalEmbedder::prefetch("org/local-dir-model", &opts).is_err());

        unsafe {
            std::env::remove_var("SKELLYCODE_OFFLINE");
            std::env::remove_var("SKELLYCODE_MODEL_MANIFEST");
            std::env::remove_var("SKELLYCODE_CACHE_DIR");
        }
    }

    #[test]
    fn prefetch_direct_release_url_verifies_sha256_and_rejects_unsafe_schemes() {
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

        // Reject unsafe schemes, credentials, empty hosts, and control characters
        let dummy_art = PinnedArtifact {
            filename: "model.safetensors".into(),
            sha256: st_sha.clone(),
            size_bytes: Some(st_bytes.len() as u64),
            url: None,
        };
        for bad_base in [
            "http://github.com/MarMv-nodev/SkellyCode/releases/download/v1",
            "file:///etc/passwd",
            "ftp://example.com/releases/v1",
            "https://user:pass@github.com/releases/v1",
            "https://",
            "https://github.com/releases/v1\n",
        ] {
            let bad_spec = PinnedModelSpec {
                model_id: "skellyembed/test-release".into(),
                commit_sha: String::new(),
                download_base_url: Some(bad_base.into()),
                artifacts: vec![dummy_art.clone()],
            };
            assert!(
                resolve_artifact_download_url(&bad_spec, &dummy_art, None).is_err(),
                "expected rejection for base URL: {bad_base:?}"
            );
        }
        let bare_origin_art = PinnedArtifact {
            filename: "model.safetensors".into(),
            sha256: st_sha.clone(),
            size_bytes: Some(st_bytes.len() as u64),
            url: Some("https://github.com".into()),
        };
        let bare_spec = PinnedModelSpec {
            model_id: "skellyembed/test-release".into(),
            commit_sha: String::new(),
            download_base_url: None,
            artifacts: vec![bare_origin_art.clone()],
        };
        assert!(resolve_artifact_download_url(&bare_spec, &bare_origin_art, None).is_err());

        // Loopback server emulating GitHub Releases flat URLs
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let tok_srv = tok_bytes.clone();
        let st_srv = st_bytes.clone();
        let tamper = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let tamper_c = Arc::clone(&tamper);

        let srv = std::thread::spawn(move || {
            for _ in 0..7 {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let mut req_buf = [0u8; 2048];
                let n = stream.read(&mut req_buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&req_buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("");
                let (status, body): (&str, Vec<u8>) = if path
                    == "/releases/download/v-test/tokenizer.json"
                    || path == "/mirror/tokenizer.json"
                {
                    ("200 OK", tok_srv.clone())
                } else if path == "/releases/download/v-test/model.safetensors"
                    || path == "/mirror/model.safetensors"
                {
                    let mut b = st_srv.clone();
                    if tamper_c.load(std::sync::atomic::Ordering::SeqCst) {
                        b[0] ^= 0xff;
                    }
                    ("200 OK", b)
                } else {
                    ("404 Not Found", b"not found".to_vec())
                };
                let hdr = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(hdr.as_bytes());
                let _ = stream.write_all(&body);
            }
        });

        let manifest_path = tmp.path().join("release_manifest.json");
        let manifest = serde_json::json!([
            {
                "model_id": "skellyembed/release-base",
                "download_base_url": format!("http://{addr}/releases/download/v-test"),
                "artifacts": [
                    {"filename": "tokenizer.json", "sha256": tok_sha, "size_bytes": tok_bytes.len()},
                    {"filename": "model.safetensors", "sha256": st_sha, "size_bytes": st_bytes.len()}
                ]
            },
            {
                "model_id": "skellyembed/release-explicit-url",
                "artifacts": [
                    {
                        "filename": "tokenizer.json",
                        "sha256": tok_sha,
                        "size_bytes": tok_bytes.len(),
                        "url": format!("http://{addr}/releases/download/v-test/tokenizer.json")
                    },
                    {
                        "filename": "model.safetensors",
                        "sha256": st_sha,
                        "size_bytes": st_bytes.len(),
                        "url": format!("http://{addr}/releases/download/v-test/model.safetensors")
                    }
                ]
            }
        ]);
        fs::write(&manifest_path, manifest.to_string()).unwrap();

        let cache_dir = tmp.path().join("cache");
        unsafe {
            std::env::set_var("SKELLYCODE_CACHE_DIR", &cache_dir);
            std::env::set_var("SKELLYCODE_MODEL_MANIFEST", &manifest_path);
            std::env::remove_var("SKELLYCODE_OFFLINE");
            std::env::remove_var("HF_HUB_OFFLINE");
            std::env::remove_var("SKELLYCODE_MODEL_BASE_URL");
        }

        // 1. Tampered weights fail closed on SHA-256 and leave no final file
        let err =
            LocalEmbedder::prefetch("skellyembed/release-base", &ModelDownloadOptions::default())
                .unwrap_err();
        assert!(
            err.to_string().to_ascii_lowercase().contains("sha-256"),
            "got: {err}"
        );
        assert!(
            !cache_dir
                .join("models/skellyembed_release-base/model.safetensors")
                .exists()
        );

        // 2. Valid download via download_base_url succeeds
        tamper.store(false, std::sync::atomic::Ordering::SeqCst);
        let emb =
            LocalEmbedder::prefetch("skellyembed/release-base", &ModelDownloadOptions::default())
                .unwrap();
        assert_eq!(emb.dims(), 4);
        assert!(
            LocalEmbedder::load_cached_only("skellyembed/release-base")
                .unwrap()
                .is_some()
        );

        // 3. Per-artifact explicit `url` succeeds
        let emb2 = LocalEmbedder::prefetch(
            "skellyembed/release-explicit-url",
            &ModelDownloadOptions::default(),
        )
        .unwrap();
        assert_eq!(emb2.dims(), 4);

        // 4. `--base-url` overrides `download_base_url` cleanly for flat-layout models
        let cache_dir2 = tmp.path().join("cache_mirror");
        unsafe {
            std::env::set_var("SKELLYCODE_CACHE_DIR", &cache_dir2);
        }
        let mirror_opts = ModelDownloadOptions {
            base_url: Some(format!("http://{addr}/mirror")),
            ..Default::default()
        };
        let emb3 = LocalEmbedder::prefetch("skellyembed/release-base", &mirror_opts).unwrap();
        assert_eq!(emb3.dims(), 4);

        let _ = srv.join();
        unsafe {
            std::env::remove_var("SKELLYCODE_CACHE_DIR");
            std::env::remove_var("SKELLYCODE_MODEL_MANIFEST");
            std::env::remove_var("SKELLYCODE_MODEL_BASE_URL");
        }
    }

    #[test]
    fn external_manifest_preserves_hf_backwards_compatibility_and_overrides_builtin() {
        let _g = EMB_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = tempfile::tempdir().unwrap();
        let commit = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

        // Legacy JSON manifest (no download_base_url / url fields)
        let json_path = tmp.path().join("legacy.json");
        let json_manifest = serde_json::json!([{
            "model_id": "org/legacy-hf",
            "commit_sha": commit,
            "artifacts": [
                {"filename": "tokenizer.json", "sha256": "0000000000000000000000000000000000000000000000000000000000000000", "size_bytes": 128}
            ]
        }]);
        fs::write(&json_path, json_manifest.to_string()).unwrap();

        unsafe {
            std::env::set_var("SKELLYCODE_MODEL_MANIFEST", &json_path);
        }
        let hf_spec = lookup_pinned_model("org/legacy-hf").unwrap().unwrap();
        let hf_url = resolve_artifact_download_url(&hf_spec, &hf_spec.artifacts[0], None).unwrap();
        assert_eq!(
            hf_url,
            format!("https://huggingface.co/org/legacy-hf/resolve/{commit}/tokenizer.json")
        );
        let mirror_url = resolve_artifact_download_url(
            &hf_spec,
            &hf_spec.artifacts[0],
            Some("https://mirror.internal/hf"),
        )
        .unwrap();
        assert_eq!(
            mirror_url,
            format!("https://mirror.internal/hf/org/legacy-hf/resolve/{commit}/tokenizer.json")
        );
        // Built-in model remains available when not overridden in external manifest
        let builtin = lookup_pinned_model(OFFICIAL_SKELLYEMBED_MODEL_ID)
            .unwrap()
            .unwrap();
        assert_eq!(builtin.model_id, OFFICIAL_SKELLYEMBED_MODEL_ID);

        // Legacy TOML manifest + override of built-in model_id
        let toml_path = tmp.path().join("legacy.toml");
        fs::write(
            &toml_path,
            format!(
                r#"
[[models]]
model_id = "{OFFICIAL_SKELLYEMBED_MODEL_ID}"
download_base_url = "https://mirror.corp.example/skellyembed"

[[models.artifacts]]
filename = "tokenizer.json"
sha256 = "1111111111111111111111111111111111111111111111111111111111111111"
"#
            ),
        )
        .unwrap();
        unsafe {
            std::env::set_var("SKELLYCODE_MODEL_MANIFEST", &toml_path);
        }
        let overridden = lookup_pinned_model(OFFICIAL_SKELLYEMBED_MODEL_ID)
            .unwrap()
            .unwrap();
        assert_eq!(
            overridden.download_base_url.as_deref(),
            Some("https://mirror.corp.example/skellyembed")
        );

        unsafe {
            std::env::remove_var("SKELLYCODE_MODEL_MANIFEST");
        }
    }
    #[test]
    fn dot_f32_i8_matches_scalar_reference_and_handles_edge_cases() {
        fn scalar_ref(q: &[f32], qv: &[i8], scale: f32) -> f32 {
            if q.len() != qv.len() || scale <= 0.0 || !scale.is_finite() {
                return 0.0;
            }
            let mut acc = 0.0f32;
            for (&a, &b) in q.iter().zip(qv) {
                acc += a * (b as f32);
            }
            acc * scale
        }

        // Edge cases: empty, mismatched lengths, non-positive or non-finite scale
        assert_eq!(dot_f32_i8(&[], &[], 0.5), 0.0);
        assert_eq!(dot_f32_i8(&[1.0, 2.0], &[1], 0.5), 0.0);
        assert_eq!(dot_f32_i8(&[1.0; 8], &[10; 8], 0.0), 0.0);
        assert_eq!(dot_f32_i8(&[1.0; 8], &[10; 8], -0.25), 0.0);
        assert_eq!(dot_f32_i8(&[1.0; 8], &[10; 8], f32::NAN), 0.0);
        assert_eq!(dot_f32_i8(&[1.0; 8], &[10; 8], f32::INFINITY), 0.0);

        // Numerical equivalence across multiples and non-multiples of 8 (including 256d)
        for &len in &[
            1usize, 3, 7, 8, 9, 15, 16, 17, 63, 64, 65, 255, 256, 257, 384,
        ] {
            let mut q: Vec<f32> = (0..len)
                .map(|i| (((i * 37 + 13) % 97) as f32 - 48.0) / 48.0)
                .collect();
            l2_normalize(&mut q);
            let raw: Vec<f32> = (0..len)
                .map(|i| (((i * 53 + 7) % 89) as f32 - 44.0) / 44.0)
                .collect();
            let (qv, scale) = quantize_f32_to_i8(&raw);
            let got = dot_f32_i8(&q, &qv, scale);
            let expected = scalar_ref(&q, &qv, scale);
            assert!(
                (got - expected).abs() < 1e-5,
                "len={len}: got={got}, expected={expected}, diff={}",
                (got - expected).abs()
            );
        }
    }

    #[test]
    fn f16_to_f32_lut_matches_scalar_exhaustively() {
        for bits in 0..=u16::MAX {
            let got = f16_to_f32(bits).to_bits();
            let expected = f16_to_f32_scalar(bits).to_bits();
            assert_eq!(
                got, expected,
                "f16 LUT mismatch for bits=0x{bits:04x}: got=0x{got:08x}, expected=0x{expected:08x}"
            );
        }

        // Spot-check special IEEE-754 half-precision encodings
        assert_eq!(f16_to_f32(0x0000).to_bits(), 0.0f32.to_bits());
        assert_eq!(f16_to_f32(0x8000).to_bits(), (-0.0f32).to_bits());
        assert!(f16_to_f32(0x0001).is_normal() && f16_to_f32(0x0001) > 0.0);
        assert!(f16_to_f32(0x03ff).is_normal() && f16_to_f32(0x03ff) > 0.0);
        assert_eq!(f16_to_f32(0x7c00), f32::INFINITY);
        assert_eq!(f16_to_f32(0xfc00), f32::NEG_INFINITY);
        assert!(f16_to_f32(0x7e00).is_nan());
        assert!(f16_to_f32(0x7fff).is_nan());
        assert!(f16_to_f32(0xffff).is_nan());
    }

    #[test]
    fn embed_batch_matches_embed_one_bit_for_bit_for_f16_and_f32() {
        fn build_embedder(dir: &Path, dtype: &str, with_unk: bool) -> LocalEmbedder {
            let vocab = if with_unk {
                serde_json::json!({
                    "[UNK]": 0,
                    "grass": 1,
                    "foliage": 2,
                    "vehicle": 3,
                    "##bend": 4,
                    "validación": 5
                })
            } else {
                serde_json::json!({
                    "grass": 1,
                    "foliage": 2,
                    "vehicle": 3,
                    "##bend": 4,
                    "validación": 5
                })
            };
            let tok = serde_json::json!({
                "model": {
                    "type": "WordPiece",
                    "continuing_subword_prefix": "##",
                    "vocab": vocab
                }
            });
            atomic_write(
                &dir.join("tokenizer.json"),
                tok.to_string().as_bytes(),
                false,
            )
            .unwrap();
            let rows: [[f32; 4]; 6] = [
                [0.0, 0.0, 0.0, 1.0],
                [0.95, 0.3, -0.05, 0.1],
                [0.92, 0.38, 0.1, -0.02],
                [-0.1, 0.05, 0.98, 0.15],
                [0.85, 0.5, -0.1, 0.0],
                [0.2, 0.7, 0.3, -0.4],
            ];
            let tensor: Vec<u8> = if dtype == "F16" {
                rows.into_iter()
                    .flatten()
                    .flat_map(|x| f32_to_f16_bits(x).to_le_bytes())
                    .collect()
            } else {
                rows.into_iter()
                    .flatten()
                    .flat_map(f32::to_le_bytes)
                    .collect()
            };
            let hdr = serde_json::json!({
                "embeddings": {
                    "dtype": dtype,
                    "shape": [6, 4],
                    "data_offsets": [0, tensor.len()]
                }
            })
            .to_string();
            let mut bytes = (hdr.len() as u64).to_le_bytes().to_vec();
            bytes.extend_from_slice(hdr.as_bytes());
            bytes.extend_from_slice(&tensor);
            atomic_write(&dir.join("model.safetensors"), &bytes, false).unwrap();
            LocalEmbedder::load_from_dir(&format!("batch-test-{dtype}"), dir).unwrap()
        }

        let corpus = [
            "grass",
            "",
            "zzzzqqqq unknownword",
            "foliagebend vehicle",
            "   ---   !!!   ",
            "VALIDACIÓN grass",
            "vehicle zzzzqqqq",
            "foliage grass validación",
        ];
        let full_batch: Vec<String> = (0..80)
            .map(|i| corpus[i % corpus.len()].to_string())
            .collect();

        for dtype in ["F16", "F32"] {
            for with_unk in [true, false] {
                let tmp = tempfile::tempdir().unwrap();
                let emb = build_embedder(tmp.path(), dtype, with_unk);
                let dyn_emb: &dyn Embedder = &emb;

                for &len in &[
                    0usize,
                    1,
                    PARALLEL_EMBED_THRESHOLD - 1,
                    PARALLEL_EMBED_THRESHOLD,
                    64,
                    full_batch.len(),
                ] {
                    let slice = &full_batch[..len];
                    let expected: Vec<Vec<u32>> = slice
                        .iter()
                        .map(|t| emb.embed_one(t).into_iter().map(f32::to_bits).collect())
                        .collect();
                    let got: Vec<Vec<u32>> = emb
                        .embed_batch(slice)
                        .into_iter()
                        .map(|v| v.into_iter().map(f32::to_bits).collect())
                        .collect();
                    let got_dyn: Vec<Vec<u32>> = dyn_emb
                        .embed_batch(slice)
                        .into_iter()
                        .map(|v| v.into_iter().map(f32::to_bits).collect())
                        .collect();

                    assert_eq!(got, expected, "dtype={dtype} with_unk={with_unk} len={len}");
                    assert_eq!(
                        got_dyn, expected,
                        "dyn Embedder mismatch: dtype={dtype} with_unk={with_unk} len={len}"
                    );
                }
            }
        }
    }
}

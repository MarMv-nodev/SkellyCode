//! Secure MCP Streamable HTTP server (`skellycode serve --http`) on `rmcp` + Axum:
//! - Explicit Host AND Origin validation (403 Forbidden) on ALL routes against DNS rebinding (CVE-2025-66414/66416).
//! - Automatic CSPRNG ephemeral Bearer token on loopback by default (zero insecure-by-default binds).
//! - `MCP-Protocol-Version` validation against `rmcp::model::ProtocolVersion::KNOWN_VERSIONS` (400).
//! - `Mcp-Session-Id` strictly bound to authenticated principal (403 on cross-principal reuse; never auth).
//! - Body size cap (`DefaultBodyLimit`, 413), per-client token-bucket rate limiter (429), opt-in `0600` JSONL audit log.
//! - OAuth 2.1 Resource Server (RFC 9728 `/.well-known/oauth-protected-resource`, RFC 8707 strict `aud`, zero token passthrough).

use crate::mcp::{SkellyCodeMcp, canonicalize_allowed_roots};
use anyhow::{Context, Result, bail};
use axum::{
    Json, Router,
    body::Body,
    extract::{DefaultBodyLimit, Request, State},
    http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::Utc;
use constant_time_eq::constant_time_eq;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header, jwk::JwkSet};
use rmcp::{
    model::ProtocolVersion,
    transport::streamable_http_server::{
        StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
    },
};
use serde::{Deserialize, Serialize};
use skellycode_core::{create_dir_all_private, harden_file_mode_private};
use std::{
    collections::{HashMap, HashSet},
    fs::{self, OpenOptions},
    io::Write,
    net::IpAddr,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

pub const DEFAULT_MAX_BODY_BYTES: usize = 1_048_576; // 1 MiB
pub const DEFAULT_RATE_LIMIT_RPM: u32 = 120;
const RATE_LIMIT_BURST: f64 = 30.0;
const MAX_TRACKED_SESSIONS: usize = 1024;
const MAX_TRACKED_RATE_KEYS: usize = 4096;
const SESSION_TTL: Duration = Duration::from_secs(3600);

#[derive(Debug, Clone)]
pub struct OAuthResourceServerConfig {
    pub resource_uri: String,
    pub authorization_servers: Vec<String>,
    pub jwks_file: Option<PathBuf>,
    pub jwks_json: Option<String>,
    pub required_scopes: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct HttpMcpOptions {
    pub host: String,
    pub port: u16,
    pub allow_hosts: Vec<String>,
    pub auth_token: Option<String>,
    pub insecure_no_auth: bool,
    pub default_root: Option<PathBuf>,
    pub allowed_roots: Vec<PathBuf>,
    pub max_body_bytes: usize,
    pub rate_limit_rpm: u32,
    pub audit_log: Option<PathBuf>,
    pub oauth: Option<OAuthResourceServerConfig>,
}

#[derive(Debug, Clone)]
pub struct ResolvedAuthInfo {
    pub ephemeral_token: Option<String>,
    pub oauth_enabled: bool,
    pub auth_disabled: bool,
}

pub fn is_loopback_host(host: &str) -> bool {
    let h = host.trim().trim_matches(['[', ']']).to_ascii_lowercase();
    h == "localhost" || h.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

pub fn generate_csprng_token() -> String {
    let mut bytes = [0u8; 32];
    rand::fill(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn build_allowed_hosts(bind_host: &str, extra: &[String]) -> HashSet<String> {
    let mut allowed: HashSet<String> = ["localhost", "127.0.0.1", "::1"]
        .into_iter()
        .map(String::from)
        .collect();
    let bind = bind_host
        .trim()
        .trim_matches(['[', ']'])
        .to_ascii_lowercase();
    if !bind.is_empty() && bind != "0.0.0.0" && bind != "::" {
        allowed.insert(bind);
    }
    for h in extra {
        let trimmed = h.trim();
        let clean = if let Some(after) = trimmed.strip_prefix('[') {
            after.split(']').next().unwrap_or("")
        } else {
            trimmed.split(':').next().unwrap_or("")
        }
        .to_ascii_lowercase();
        if !clean.is_empty() {
            allowed.insert(clean);
        }
    }
    allowed
}

/// Extracts and normalizes the hostname (without port or brackets) from `Host` header or HTTP/2 `:authority`.
/// Rejects duplicate `Host` headers, userinfo, backslashes, non-numeric ports, and HTTP/2 authority mismatches.
pub fn extract_host_name(headers: &HeaderMap, uri: &Uri) -> Option<String> {
    let mut host_iter = headers.get_all(header::HOST).iter();
    let first_host = host_iter.next();
    if host_iter.next().is_some() {
        return None;
    }
    let raw = if let Some(h) = first_host {
        let s = h.to_str().ok()?.trim().to_string();
        if let Some(auth) = uri.authority()
            && !auth.as_str().eq_ignore_ascii_case(&s)
        {
            return None;
        }
        s
    } else {
        uri.authority()?.as_str().trim().to_string()
    };
    parse_authority_host(&raw)
}

fn parse_authority_host(raw: &str) -> Option<String> {
    if raw.is_empty()
        || raw.contains('/')
        || raw.contains('\\')
        || raw.contains('@')
        || raw.contains('?')
        || raw.contains('#')
        || raw.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return None;
    }
    if let Some(after) = raw.strip_prefix('[') {
        let end = after.find(']')?;
        let host = &after[..end];
        let rest = &after[end + 1..];
        if !rest.is_empty() {
            let port = rest.strip_prefix(':')?;
            if port.is_empty() || port.parse::<u16>().is_err() {
                return None;
            }
        }
        return (!host.is_empty()).then(|| host.to_ascii_lowercase());
    }
    if let Some((host, port)) = raw.split_once(':') {
        if port.is_empty() || port.parse::<u16>().is_err() {
            return None;
        }
        return (!host.is_empty()).then(|| host.to_ascii_lowercase());
    }
    Some(raw.to_ascii_lowercase())
}

/// Extracts normalized hostname from an `http://` or `https://` `Origin` header (rejects `null`, `file://`, malformed).
pub fn extract_origin_host(origin: &str) -> Option<String> {
    let t = origin.trim();
    if t.chars().any(|c| c.is_control() || c.is_whitespace())
        || t.contains('\\')
        || t.contains('?')
        || t.contains('#')
    {
        return None;
    }
    let rest = t
        .strip_prefix("https://")
        .or_else(|| t.strip_prefix("http://"))?;
    let auth = rest.split('/').next()?;
    parse_authority_host(auth)
}

fn hash_short(prefix: &str, value: &str) -> String {
    let mut h = blake3::Hasher::new();
    h.update(prefix.as_bytes());
    h.update(b":");
    h.update(value.as_bytes());
    h.finalize().to_hex()[..16].to_string()
}

fn origin_of_uri(uri: &str) -> String {
    let t = uri.trim();
    if let Some((scheme, rest)) = t.split_once("://") {
        let authority = rest.split('/').next().unwrap_or("");
        if !authority.is_empty() {
            return format!("{scheme}://{authority}");
        }
    }
    t.trim_end_matches('/').to_string()
}

#[derive(Debug, Clone, Serialize)]
struct ProtectedResourceMetadata {
    resource: String,
    authorization_servers: Vec<String>,
    bearer_methods_supported: Vec<&'static str>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    scopes_supported: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct OAuthJwtClaims {
    sub: String,
    iss: String,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    scp: Option<Vec<String>>,
}

#[derive(Clone)]
struct OAuthValidator {
    resource_uri: String,
    resource_metadata_url: String,
    authorization_servers: Vec<String>,
    jwks: Arc<JwkSet>,
    required_scopes: Vec<String>,
}

impl OAuthValidator {
    fn from_config(cfg: &OAuthResourceServerConfig) -> Result<Self> {
        if cfg.resource_uri.trim().is_empty() {
            bail!("--oauth-resource-uri cannot be empty");
        }
        if cfg.authorization_servers.is_empty() {
            bail!("at least one --oauth-issuer is required for OAuth 2.1 Resource Server mode");
        }
        let jwks_raw = if let Some(ref inline) = cfg.jwks_json {
            inline.clone()
        } else if let Some(ref path) = cfg.jwks_file {
            fs::read_to_string(path)
                .with_context(|| format!("failed reading --oauth-jwks-file {}", path.display()))?
        } else {
            bail!("--oauth-jwks-file is required for OAuth 2.1 Resource Server mode");
        };
        let jwks: JwkSet = serde_json::from_str(&jwks_raw).context("invalid JWKS JSON")?;
        if jwks.keys.is_empty() {
            bail!("JWKS contains zero keys");
        }
        let resource_uri = cfg.resource_uri.trim().to_string();
        let resource_metadata_url = format!(
            "{}/.well-known/oauth-protected-resource",
            origin_of_uri(&resource_uri)
        );
        Ok(Self {
            resource_uri,
            resource_metadata_url,
            authorization_servers: cfg.authorization_servers.clone(),
            jwks: Arc::new(jwks),
            required_scopes: cfg.required_scopes.clone(),
        })
    }

    fn metadata(&self) -> ProtectedResourceMetadata {
        ProtectedResourceMetadata {
            resource: self.resource_uri.clone(),
            authorization_servers: self.authorization_servers.clone(),
            bearer_methods_supported: vec!["header"],
            scopes_supported: self.required_scopes.clone(),
        }
    }

    fn verify_token(&self, token: &str) -> std::result::Result<String, (StatusCode, &'static str)> {
        let hdr =
            decode_header(token).map_err(|_| (StatusCode::UNAUTHORIZED, "invalid JWT header"))?;
        if !matches!(
            hdr.alg,
            Algorithm::RS256 | Algorithm::ES256 | Algorithm::EdDSA
        ) {
            return Err((
                StatusCode::UNAUTHORIZED,
                "unsupported JWT signing algorithm",
            ));
        }
        let jwk = match hdr.kid.as_deref() {
            Some(kid) => self.jwks.find(kid),
            None if self.jwks.keys.len() == 1 => self.jwks.keys.first(),
            None => None,
        }
        .ok_or((StatusCode::UNAUTHORIZED, "unknown JWT signing key"))?;

        if let Some(ref pk_use) = jwk.common.public_key_use
            && *pk_use != jsonwebtoken::jwk::PublicKeyUse::Signature
        {
            return Err((
                StatusCode::UNAUTHORIZED,
                "JWK is not permitted for signature verification",
            ));
        }

        let key =
            DecodingKey::from_jwk(jwk).map_err(|_| (StatusCode::UNAUTHORIZED, "invalid JWK"))?;
        let mut validation = Validation::new(hdr.alg);
        validation.leeway = 30;
        validation.validate_exp = true;
        validation.validate_nbf = true;
        validation.set_audience(&[&self.resource_uri]);
        validation.set_issuer(&self.authorization_servers);

        let data = decode::<OAuthJwtClaims>(token, &key, &validation).map_err(|_| {
            (
                StatusCode::UNAUTHORIZED,
                "invalid or expired JWT access token",
            )
        })?;

        if data.claims.sub.trim().is_empty() || data.claims.iss.trim().is_empty() {
            return Err((
                StatusCode::UNAUTHORIZED,
                "JWT missing required subject/issuer claim",
            ));
        }

        if !self.required_scopes.is_empty() {
            let mut granted: HashSet<&str> = HashSet::new();
            if let Some(ref s) = data.claims.scope {
                granted.extend(s.split_whitespace());
            }
            if let Some(ref arr) = data.claims.scp {
                granted.extend(arr.iter().map(String::as_str));
            }
            if !self
                .required_scopes
                .iter()
                .all(|req| granted.contains(req.as_str()))
            {
                return Err((StatusCode::FORBIDDEN, "insufficient_scope"));
            }
        }
        Ok(hash_short(
            "oauth",
            &format!("{}:{}", data.claims.iss, data.claims.sub),
        ))
    }
}

#[derive(Clone)]
enum AuthMode {
    Bearer(Arc<String>),
    OAuth(OAuthValidator),
    Disabled,
}

struct RateBucket {
    tokens: f64,
    last: Instant,
}

#[derive(Clone)]
struct SecurityState {
    allowed_hosts: Arc<HashSet<String>>,
    auth: AuthMode,
    max_body_bytes: usize,
    rate_limit_rpm: u32,
    buckets: Arc<Mutex<HashMap<String, RateBucket>>>,
    sessions: Arc<Mutex<HashMap<String, (String, Instant)>>>,
    audit_log: Option<Arc<PathBuf>>,
    audit_lock: Arc<Mutex<()>>,
}

impl SecurityState {
    fn check_rate_limit(&self, key: &str) -> bool {
        if self.rate_limit_rpm == 0 {
            return true;
        }
        let mut map = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        if map.len() >= MAX_TRACKED_RATE_KEYS && !map.contains_key(key) {
            map.retain(|_, b| now.duration_since(b.last) < Duration::from_secs(120));
            if map.len() >= MAX_TRACKED_RATE_KEYS
                && let Some(oldest_k) = map
                    .iter()
                    .min_by_key(|(_, b)| b.last)
                    .map(|(k, _)| k.clone())
            {
                map.remove(&oldest_k);
            }
        }
        let refill_per_sec = self.rate_limit_rpm as f64 / 60.0;
        let cap = (self.rate_limit_rpm as f64).clamp(1.0, RATE_LIMIT_BURST);
        let b = map.entry(key.to_string()).or_insert(RateBucket {
            tokens: cap,
            last: now,
        });
        let elapsed = now.duration_since(b.last).as_secs_f64();
        b.tokens = (b.tokens + elapsed * refill_per_sec).min(cap);
        b.last = now;
        if b.tokens >= 1.0 {
            b.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    fn write_audit(
        &self,
        method: &str,
        path: &str,
        status: u16,
        principal: &str,
        proto: Option<&str>,
        latency_ms: u128,
    ) {
        let Some(ref log_path) = self.audit_log else {
            return;
        };
        let _g = self.audit_lock.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(parent) = log_path.parent() {
            let _ = create_dir_all_private(parent);
        }
        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        if let Ok(mut f) = opts.open(log_path.as_path()) {
            let line = serde_json::json!({
                "ts": Utc::now().to_rfc3339(),
                "method": method,
                "path": path,
                "status": status,
                "principal": principal,
                "mcp_protocol_version": proto,
                "latency_ms": latency_ms,
            });
            let _ = writeln!(f, "{line}");
            harden_file_mode_private(log_path);
        }
    }
}

fn is_discovery_path(path: &str) -> bool {
    path == "/.well-known/oauth-protected-resource"
        || path == "/.well-known/oauth-protected-resource/mcp"
}

async fn security_middleware(
    State(st): State<SecurityState>,
    req: Request,
    next: Next,
) -> Response {
    let started = Instant::now();
    let method = req.method().as_str().to_string();
    let path = req.uri().path().to_string();
    let proto_hdr = req
        .headers()
        .get("mcp-protocol-version")
        .and_then(|v| v.to_str().ok())
        .map(String::from);

    // 1. Strict Host validation on EVERY route (anti-DNS-rebinding CVE-2025-66414/66416).
    let host_ok =
        extract_host_name(req.headers(), req.uri()).is_some_and(|h| st.allowed_hosts.contains(&h));
    if !host_ok {
        st.write_audit(
            &method,
            &path,
            StatusCode::FORBIDDEN.as_u16(),
            "unauthenticated",
            proto_hdr.as_deref(),
            started.elapsed().as_millis(),
        );
        return (
            StatusCode::FORBIDDEN,
            "Forbidden: untrusted or missing Host header",
        )
            .into_response();
    }

    // 2. Strict Origin validation whenever Origin is present (reject duplicate Origin headers).
    let mut origin_iter = req.headers().get_all(header::ORIGIN).iter();
    if let Some(origin) = origin_iter.next() {
        let ok = origin_iter.next().is_none()
            && origin
                .to_str()
                .ok()
                .and_then(extract_origin_host)
                .is_some_and(|h| st.allowed_hosts.contains(&h));
        if !ok {
            st.write_audit(
                &method,
                &path,
                StatusCode::FORBIDDEN.as_u16(),
                "unauthenticated",
                proto_hdr.as_deref(),
                started.elapsed().as_millis(),
            );
            return (StatusCode::FORBIDDEN, "Forbidden: untrusted Origin header").into_response();
        }
    }

    // 3. RFC 9728 Protected Resource Metadata discovery is unauthenticated (still Host/Origin guarded).
    if is_discovery_path(&path) {
        let resp = next.run(req).await;
        st.write_audit(
            &method,
            &path,
            resp.status().as_u16(),
            "discovery",
            proto_hdr.as_deref(),
            started.elapsed().as_millis(),
        );
        return resp;
    }

    // 4. Validate MCP-Protocol-Version header on /mcp when supplied.
    if path.starts_with("/mcp")
        && let Some(raw_ver) = req.headers().get("mcp-protocol-version")
    {
        let valid = raw_ver.to_str().ok().is_some_and(|v| {
            ProtocolVersion::KNOWN_VERSIONS
                .iter()
                .any(|k| k.as_str() == v)
        });
        if !valid {
            let supported: Vec<&str> = ProtocolVersion::KNOWN_VERSIONS
                .iter()
                .map(ProtocolVersion::as_str)
                .collect();
            st.write_audit(
                &method,
                &path,
                StatusCode::BAD_REQUEST.as_u16(),
                "unauthenticated",
                proto_hdr.as_deref(),
                started.elapsed().as_millis(),
            );
            return (
                StatusCode::BAD_REQUEST,
                format!(
                    "Bad Request: unsupported MCP-Protocol-Version (supported: {})",
                    supported.join(", ")
                ),
            )
                .into_response();
        }
    }

    // 5. Authenticate principal BEFORE checking session IDs (Mcp-Session-Id is NEVER authentication).
    let bearer = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| {
            s.strip_prefix("Bearer ")
                .or_else(|| s.strip_prefix("bearer "))
        })
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let principal = match &st.auth {
        AuthMode::Disabled => "anonymous".to_string(),
        AuthMode::Bearer(expected) => {
            let ok =
                bearer.is_some_and(|tok| constant_time_eq(tok.as_bytes(), expected.as_bytes()));
            if !ok {
                let mut resp = (
                    StatusCode::UNAUTHORIZED,
                    "Unauthorized: valid Bearer token required",
                )
                    .into_response();
                resp.headers_mut()
                    .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
                st.write_audit(
                    &method,
                    &path,
                    StatusCode::UNAUTHORIZED.as_u16(),
                    "unauthenticated",
                    proto_hdr.as_deref(),
                    started.elapsed().as_millis(),
                );
                return resp;
            }
            hash_short("bearer", expected)
        }
        AuthMode::OAuth(validator) => {
            let Some(tok) = bearer else {
                let mut resp = (
                    StatusCode::UNAUTHORIZED,
                    "Unauthorized: valid OAuth 2.1 Bearer access token required",
                )
                    .into_response();
                if let Ok(hdr_val) = HeaderValue::from_str(&format!(
                    "Bearer resource_metadata=\"{}\"",
                    validator.resource_metadata_url
                )) {
                    resp.headers_mut().insert(header::WWW_AUTHENTICATE, hdr_val);
                }
                st.write_audit(
                    &method,
                    &path,
                    StatusCode::UNAUTHORIZED.as_u16(),
                    "unauthenticated",
                    proto_hdr.as_deref(),
                    started.elapsed().as_millis(),
                );
                return resp;
            };
            match validator.verify_token(tok) {
                Ok(p) => p,
                Err((code, msg)) => {
                    let mut resp = (code, msg).into_response();
                    if code == StatusCode::UNAUTHORIZED {
                        if let Ok(hdr_val) = HeaderValue::from_str(&format!(
                            "Bearer resource_metadata=\"{}\"",
                            validator.resource_metadata_url
                        )) {
                            resp.headers_mut().insert(header::WWW_AUTHENTICATE, hdr_val);
                        }
                    } else if code == StatusCode::FORBIDDEN && msg == "insufficient_scope" {
                        let scope_str = validator.required_scopes.join(" ");
                        if let Ok(hdr_val) = HeaderValue::from_str(&format!(
                            "Bearer error=\"insufficient_scope\", scope=\"{scope_str}\", resource_metadata=\"{}\"",
                            validator.resource_metadata_url
                        )) {
                            resp.headers_mut().insert(header::WWW_AUTHENTICATE, hdr_val);
                        }
                    }
                    st.write_audit(
                        &method,
                        &path,
                        code.as_u16(),
                        "unauthenticated",
                        proto_hdr.as_deref(),
                        started.elapsed().as_millis(),
                    );
                    return resp;
                }
            }
        }
    };

    // 6. Rate limiting per authenticated principal.
    if !st.check_rate_limit(&principal) {
        let mut resp = (
            StatusCode::TOO_MANY_REQUESTS,
            "Too Many Requests: rate limit exceeded",
        )
            .into_response();
        resp.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
        st.write_audit(
            &method,
            &path,
            StatusCode::TOO_MANY_REQUESTS.as_u16(),
            &principal,
            proto_hdr.as_deref(),
            started.elapsed().as_millis(),
        );
        return resp;
    }

    // 7. Enforce request body size cap on ALL routes (including Tower route_service `/mcp` and chunked bodies).
    if let Some(cl) = req
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<usize>().ok())
        && cl > st.max_body_bytes
    {
        st.write_audit(
            &method,
            &path,
            StatusCode::PAYLOAD_TOO_LARGE.as_u16(),
            &principal,
            proto_hdr.as_deref(),
            started.elapsed().as_millis(),
        );
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            "Payload Too Large: request body exceeds limit",
        )
            .into_response();
    }

    // 8. Enforce Mcp-Session-Id <-> authenticated principal binding (FAIL CLOSED: prevents cross-principal session hijack).
    let session_hdr_name = HeaderName::from_static("mcp-session-id");
    if let Some(req_sid) = req
        .headers()
        .get(&session_hdr_name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let mut map = st.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        map.retain(|_, (_, ts)| now.duration_since(*ts) < SESSION_TTL);
        match map.get_mut(req_sid) {
            Some((owner, ts)) if owner == &principal => {
                *ts = now;
            }
            Some(_) => {
                st.write_audit(
                    &method,
                    &path,
                    StatusCode::FORBIDDEN.as_u16(),
                    &principal,
                    proto_hdr.as_deref(),
                    started.elapsed().as_millis(),
                );
                return (
                    StatusCode::FORBIDDEN,
                    "Forbidden: Mcp-Session-Id is bound to a different principal",
                )
                    .into_response();
            }
            None => {
                st.write_audit(
                    &method,
                    &path,
                    StatusCode::NOT_FOUND.as_u16(),
                    &principal,
                    proto_hdr.as_deref(),
                    started.elapsed().as_millis(),
                );
                return (StatusCode::NOT_FOUND, "Session not found or expired").into_response();
            }
        }
    }

    let req = if matches!(
        *req.method(),
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    ) {
        let (parts, body) = req.into_parts();
        match axum::body::to_bytes(body, st.max_body_bytes).await {
            Ok(bytes) => Request::from_parts(parts, Body::from(bytes)),
            Err(_) => {
                st.write_audit(
                    &method,
                    &path,
                    StatusCode::PAYLOAD_TOO_LARGE.as_u16(),
                    &principal,
                    proto_hdr.as_deref(),
                    started.elapsed().as_millis(),
                );
                return (
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "Payload Too Large: request body exceeds limit",
                )
                    .into_response();
            }
        }
    } else {
        req
    };

    let resp = next.run(req).await;

    // Bind newly issued Mcp-Session-Id response header to the authenticated principal (evict oldest, never clear all).
    if let Some(resp_sid) = resp
        .headers()
        .get(&session_hdr_name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let mut map = st.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        if map.len() >= MAX_TRACKED_SESSIONS {
            map.retain(|_, (_, ts)| now.duration_since(*ts) < SESSION_TTL);
            if map.len() >= MAX_TRACKED_SESSIONS
                && let Some(oldest_k) = map
                    .iter()
                    .min_by_key(|(_, (_, ts))| *ts)
                    .map(|(k, _)| k.clone())
            {
                map.remove(&oldest_k);
            }
        }
        map.entry(resp_sid.to_string())
            .or_insert_with(|| (principal.clone(), now));
    }

    st.write_audit(
        &method,
        &path,
        resp.status().as_u16(),
        &principal,
        proto_hdr.as_deref(),
        started.elapsed().as_millis(),
    );
    resp
}

pub fn validate_http_options(opts: &HttpMcpOptions) -> Result<()> {
    let has_token = opts
        .auth_token
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());
    let has_oauth = opts.oauth.is_some();
    if !is_loopback_host(&opts.host) && !has_token && !has_oauth && !opts.insecure_no_auth {
        bail!(
            "refusing to bind MCP HTTP server on non-loopback host '{}' without authentication. Pass --auth-token / SKELLYCODE_TOKEN, configure OAuth 2.1 (--oauth-resource-uri / --oauth-issuer / --oauth-jwks-file), bind to 127.0.0.1 behind `tailscale serve`, or explicitly pass --insecure-no-auth.",
            opts.host
        );
    }
    if !is_loopback_host(&opts.host) && opts.allowed_roots.is_empty() && opts.default_root.is_none()
    {
        bail!(
            "refusing to bind MCP HTTP server on non-loopback host '{}' without --allowed-root <DIR> or --root <DIR>.",
            opts.host
        );
    }
    Ok(())
}

pub fn build_http_mcp_router_with_info(
    opts: &HttpMcpOptions,
) -> Result<(Router, ResolvedAuthInfo)> {
    validate_http_options(opts)?;
    let raw_roots = if !opts.allowed_roots.is_empty() {
        opts.allowed_roots.clone()
    } else if let Some(ref r) = opts.default_root {
        vec![r.clone()]
    } else {
        vec![
            std::env::current_dir()
                .context("failed to determine current directory for HTTP sandbox")?,
        ]
    };
    let effective_allowed_roots = canonicalize_allowed_roots(&raw_roots)?;
    let allowed = build_allowed_hosts(&opts.host, &opts.allow_hosts);

    let max_body = if opts.max_body_bytes == 0 {
        DEFAULT_MAX_BODY_BYTES
    } else {
        opts.max_body_bytes
    };
    let mut cfg = StreamableHttpServerConfig::default();
    cfg.allowed_hosts = allowed.iter().cloned().collect();
    cfg.json_response = true;
    cfg.max_request_body_bytes = max_body;

    let default_root = opts.default_root.clone();
    let shared_cache = Arc::new(crate::ops::RepoSessionCache::default());
    let mcp = StreamableHttpService::new(
        move || {
            Ok(SkellyCodeMcp::with_policy_and_cache(
                default_root.clone(),
                effective_allowed_roots.clone(),
                Arc::clone(&shared_cache),
            ))
        },
        Arc::new(LocalSessionManager::default()),
        cfg,
    );

    let (auth_mode, resolved_info, oauth_meta) = if let Some(ref oauth_cfg) = opts.oauth {
        let validator = OAuthValidator::from_config(oauth_cfg)?;
        let meta = validator.metadata();
        (
            AuthMode::OAuth(validator),
            ResolvedAuthInfo {
                ephemeral_token: None,
                oauth_enabled: true,
                auth_disabled: false,
            },
            Some(meta),
        )
    } else if let Some(tok) = opts
        .auth_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        (
            AuthMode::Bearer(Arc::new(tok.to_string())),
            ResolvedAuthInfo {
                ephemeral_token: None,
                oauth_enabled: false,
                auth_disabled: false,
            },
            None,
        )
    } else if opts.insecure_no_auth {
        (
            AuthMode::Disabled,
            ResolvedAuthInfo {
                ephemeral_token: None,
                oauth_enabled: false,
                auth_disabled: true,
            },
            None,
        )
    } else {
        // Automatic CSPRNG ephemeral Bearer token on loopback by default.
        let ephem = generate_csprng_token();
        (
            AuthMode::Bearer(Arc::new(ephem.clone())),
            ResolvedAuthInfo {
                ephemeral_token: Some(ephem),
                oauth_enabled: false,
                auth_disabled: false,
            },
            None,
        )
    };

    let sec = SecurityState {
        allowed_hosts: Arc::new(allowed),
        auth: auth_mode,
        max_body_bytes: max_body,
        rate_limit_rpm: opts.rate_limit_rpm,
        buckets: Arc::new(Mutex::new(HashMap::new())),
        sessions: Arc::new(Mutex::new(HashMap::new())),
        audit_log: opts.audit_log.clone().map(Arc::new),
        audit_lock: Arc::new(Mutex::new(())),
    };

    let mut router = Router::new()
        .route_service("/mcp", mcp)
        .route("/health", get(|| async { "ok" }))
        .layer(DefaultBodyLimit::max(max_body));

    if let Some(meta) = oauth_meta {
        let m1 = Arc::new(meta);
        let m2 = Arc::clone(&m1);
        router = router
            .route(
                "/.well-known/oauth-protected-resource",
                get(move || {
                    let m = Arc::clone(&m1);
                    async move { Json((*m).clone()) }
                }),
            )
            .route(
                "/.well-known/oauth-protected-resource/mcp",
                get(move || {
                    let m = Arc::clone(&m2);
                    async move { Json((*m).clone()) }
                }),
            );
    }

    let router = router.layer(middleware::from_fn_with_state(sec, security_middleware));
    Ok((router, resolved_info))
}

#[allow(dead_code)]
pub fn build_http_mcp_router(opts: &HttpMcpOptions) -> Result<Router> {
    build_http_mcp_router_with_info(opts).map(|(r, _)| r)
}

pub async fn serve_http_mcp(opts: HttpMcpOptions) -> Result<()> {
    let (app, info) = build_http_mcp_router_with_info(&opts)?;
    let bind = if opts.host.contains(':') && !opts.host.starts_with('[') {
        format!("[{}]:{}", opts.host, opts.port)
    } else {
        format!("{}:{}", opts.host, opts.port)
    };
    let listener = tokio::net::TcpListener::bind(&bind)
        .await
        .with_context(|| format!("failed to bind MCP Streamable HTTP server on {bind}"))?;
    let addr = listener.local_addr()?;

    eprintln!("SkellyCode MCP Streamable HTTP listening on http://{addr}/mcp");
    if info.oauth_enabled {
        eprintln!("Auth: OAuth 2.1 Resource Server (RFC 9728 / RFC 8707) enabled");
    } else if let Some(ref ephem) = info.ephemeral_token {
        eprintln!("Auth: ephemeral loopback Bearer token (pass `Authorization: Bearer {ephem}`)");
    } else if info.auth_disabled {
        eprintln!("WARN: Auth disabled via --insecure-no-auth");
    } else {
        eprintln!("Auth: static Bearer token enabled");
    }
    if is_loopback_host(&opts.host) {
        eprintln!(
            "Tip (remote/mobile HTTPS over Tailscale): tailscale serve --bg {}",
            addr.port()
        );
    }
    eprintln!("Press Ctrl+C to stop.");

    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsonwebtoken::{EncodingKey, Header, encode};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn base_opts() -> HttpMcpOptions {
        HttpMcpOptions {
            host: "127.0.0.1".into(),
            port: 0,
            allow_hosts: vec![],
            auth_token: None,
            insecure_no_auth: false,
            default_root: None,
            allowed_roots: vec![],
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            rate_limit_rpm: DEFAULT_RATE_LIMIT_RPM,
            audit_log: None,
            oauth: None,
        }
    }

    async fn raw_send(addr: std::net::SocketAddr, req: &str) -> String {
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        let _ = tokio::time::timeout(Duration::from_millis(400), s.read_to_end(&mut buf)).await;
        String::from_utf8_lossy(&buf).to_string()
    }

    #[test]
    fn refuses_non_loopback_bind_without_auth_token() {
        let mut opts = base_opts();
        opts.host = "0.0.0.0".into();
        let err = validate_http_options(&opts).unwrap_err();
        assert!(
            err.to_string().contains("auth") || err.to_string().contains("loopback"),
            "unexpected error: {err}"
        );
        opts.auth_token = Some("s3cr3t-token-123456".into());
        assert!(validate_http_options(&opts).is_err());
        opts.allowed_roots = vec![PathBuf::from("/tmp")];
        assert!(validate_http_options(&opts).is_ok());
        assert!(validate_http_options(&base_opts()).is_ok());
    }

    #[tokio::test]
    async fn enforces_origin_403_and_bearer_401_security_guardrails() {
        let mut opts = base_opts();
        opts.auth_token = Some("top-secret-bearer".into());
        opts.allow_hosts = vec!["mybox.tailnet.ts.net".into()];

        let app = build_http_mcp_router(&opts).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        // Untrusted Origin -> 403
        let evil_origin = raw_send(addr, &format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: https://evil.attacker.com\r\nAuthorization: Bearer top-secret-bearer\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}",
            addr.port()
        )).await;
        assert!(
            evil_origin.starts_with("HTTP/1.1 403"),
            "got:\n{evil_origin}"
        );

        // Untrusted Host on /health -> 403 (anti-DNS-rebinding across ALL routes)
        let evil_host = raw_send(addr, "GET /health HTTP/1.1\r\nHost: evil.attacker.com\r\nAuthorization: Bearer top-secret-bearer\r\nConnection: close\r\n\r\n").await;
        assert!(evil_host.starts_with("HTTP/1.1 403"), "got:\n{evil_host}");

        // Origin: null -> 403
        let null_origin = raw_send(addr, &format!(
            "GET /health HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: null\r\nAuthorization: Bearer top-secret-bearer\r\nConnection: close\r\n\r\n",
            addr.port()
        )).await;
        assert!(
            null_origin.starts_with("HTTP/1.1 403"),
            "got:\n{null_origin}"
        );

        // Missing Bearer -> 401
        let unauth = raw_send(addr, &format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}",
            addr.port()
        )).await;
        assert!(unauth.starts_with("HTTP/1.1 401"), "got:\n{unauth}");
        assert!(
            unauth
                .to_ascii_lowercase()
                .contains("www-authenticate: bearer")
        );

        // Invalid MCP-Protocol-Version -> 400
        let bad_ver = raw_send(addr, &format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nMCP-Protocol-Version: 1999-01-01\r\nAuthorization: Bearer top-secret-bearer\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}",
            addr.port()
        )).await;
        assert!(bad_ver.starts_with("HTTP/1.1 400"), "got:\n{bad_ver}");

        // Valid Host + Origin + Bearer -> 200
        let ok = raw_send(addr, &format!(
            "GET /health HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: https://mybox.tailnet.ts.net\r\nAuthorization: Bearer top-secret-bearer\r\nConnection: close\r\n\r\n",
            addr.port()
        )).await;
        assert!(ok.starts_with("HTTP/1.1 200"), "got:\n{ok}");
        handle.abort();
    }

    #[tokio::test]
    async fn loopback_generates_ephemeral_token_rate_limits_and_writes_secret_free_audit_log() {
        let tmp = tempfile::tempdir().unwrap();
        let audit = tmp.path().join("audit.jsonl");
        let mut opts = base_opts();
        opts.rate_limit_rpm = 2; // burst capped at 2
        opts.audit_log = Some(audit.clone());

        let (app, info) = build_http_mcp_router_with_info(&opts).unwrap();
        let ephem = info
            .ephemeral_token
            .expect("loopback must generate ephemeral token by default");
        assert!(ephem.len() >= 32);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        // Without token -> 401
        let r0 = raw_send(
            addr,
            &format!(
                "GET /health HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
                addr.port()
            ),
        )
        .await;
        assert!(r0.starts_with("HTTP/1.1 401"), "got:\n{r0}");

        // With ephemeral token -> 200 twice, then 429 on 3rd burst request
        let ok_req = format!(
            "GET /health HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {ephem}\r\nConnection: close\r\n\r\n",
            addr.port()
        );
        assert!(raw_send(addr, &ok_req).await.starts_with("HTTP/1.1 200"));
        assert!(raw_send(addr, &ok_req).await.starts_with("HTTP/1.1 200"));
        let limited = raw_send(addr, &ok_req).await;
        assert!(
            limited.starts_with("HTTP/1.1 429"),
            "expected 429, got:\n{limited}"
        );

        // Audit log exists, mode 0600 on Unix, valid JSONL, and NEVER contains raw ephemeral token
        let log_raw = fs::read_to_string(&audit).unwrap();
        assert!(
            !log_raw.contains(&ephem),
            "raw bearer token leaked into audit log!"
        );
        assert!(log_raw.lines().count() >= 4);
        for line in log_raw.lines() {
            let v: serde_json::Value = serde_json::from_str(line).unwrap();
            assert!(v.get("status").is_some() && v.get("principal").is_some());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&audit).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        handle.abort();
    }

    #[tokio::test]
    async fn oauth21_resource_server_metadata_audience_scopes_and_session_binding() {
        // RFC 8037 Appendix A.1 public Ed25519 test key vector (standard non-secret test vector)
        let d_bytes = URL_SAFE_NO_PAD
            .decode("nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A")
            .unwrap();
        let mut pkcs8_der = vec![
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20,
        ];
        pkcs8_der.extend_from_slice(&d_bytes);
        let enc_key = EncodingKey::from_ed_der(&pkcs8_der);

        let jwks_json = serde_json::json!({
            "keys": [{
                "kty": "OKP",
                "crv": "Ed25519",
                "kid": "test-ed-1",
                "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
            }]
        })
        .to_string();

        let mut opts = base_opts();
        opts.oauth = Some(OAuthResourceServerConfig {
            resource_uri: "https://mcp.example.internal/mcp".into(),
            authorization_servers: vec!["https://auth.example.internal".into()],
            jwks_file: None,
            jwks_json: Some(jwks_json),
            required_scopes: vec!["skelly:read".into()],
        });

        let (app, info) = build_http_mcp_router_with_info(&opts).unwrap();
        assert!(info.oauth_enabled);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        // 1. RFC 9728 Protected Resource Metadata discovery
        let meta_resp = raw_send(addr, &format!(
            "GET /.well-known/oauth-protected-resource HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
            addr.port()
        )).await;
        assert!(meta_resp.starts_with("HTTP/1.1 200"), "got:\n{meta_resp}");
        assert!(
            meta_resp.contains("https://mcp.example.internal/mcp")
                && meta_resp.contains("https://auth.example.internal")
        );

        // 2. Unauthenticated request -> 401 with RFC 9728 resource_metadata challenge
        let unauth = raw_send(
            addr,
            &format!(
                "GET /health HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
                addr.port()
            ),
        )
        .await;
        assert!(unauth.starts_with("HTTP/1.1 401"), "got:\n{unauth}");
        assert!(unauth.contains("resource_metadata=\"https://mcp.example.internal/.well-known/oauth-protected-resource\""));

        let now = Utc::now().timestamp();
        let sign = |sub: &str, iss: &str, aud: &str, exp: i64, scope: &str| {
            let mut h = Header::new(Algorithm::EdDSA);
            h.kid = Some("test-ed-1".into());
            let claims = serde_json::json!({
                "sub": sub, "iss": iss, "aud": aud, "exp": exp, "nbf": now - 10, "scope": scope
            });
            encode(&h, &claims, &enc_key).unwrap()
        };

        // 3. Valid JWT -> 200
        let valid_jwt = sign(
            "alice",
            "https://auth.example.internal",
            "https://mcp.example.internal/mcp",
            now + 300,
            "skelly:read",
        );
        let r_ok = raw_send(addr, &format!(
            "GET /health HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {valid_jwt}\r\nConnection: close\r\n\r\n",
            addr.port()
        )).await;
        assert!(r_ok.starts_with("HTTP/1.1 200"), "got:\n{r_ok}");

        // 4. Wrong audience (RFC 8707 confused deputy) -> 401
        let wrong_aud = sign(
            "alice",
            "https://auth.example.internal",
            "https://other.example.internal/mcp",
            now + 300,
            "skelly:read",
        );
        let r_aud = raw_send(addr, &format!(
            "GET /health HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {wrong_aud}\r\nConnection: close\r\n\r\n",
            addr.port()
        )).await;
        assert!(
            r_aud.starts_with("HTTP/1.1 401"),
            "expected 401 on wrong aud, got:\n{r_aud}"
        );

        // 5. Expired token -> 401
        let expired = sign(
            "alice",
            "https://auth.example.internal",
            "https://mcp.example.internal/mcp",
            now - 120,
            "skelly:read",
        );
        let r_exp = raw_send(addr, &format!(
            "GET /health HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {expired}\r\nConnection: close\r\n\r\n",
            addr.port()
        )).await;
        assert!(
            r_exp.starts_with("HTTP/1.1 401"),
            "expected 401 on expired jwt, got:\n{r_exp}"
        );

        // 6. Missing required scope -> 403 with RFC 6750 / MCP 2025-11-25 WWW-Authenticate challenge
        let no_scope = sign(
            "alice",
            "https://auth.example.internal",
            "https://mcp.example.internal/mcp",
            now + 300,
            "other:scope",
        );
        let r_scp = raw_send(addr, &format!(
            "GET /health HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {no_scope}\r\nConnection: close\r\n\r\n",
            addr.port()
        )).await;
        assert!(
            r_scp.starts_with("HTTP/1.1 403"),
            "expected 403 on missing scope, got:\n{r_scp}"
        );
        let r_scp_low = r_scp.to_ascii_lowercase();
        assert!(
            r_scp_low.contains("www-authenticate:")
                && r_scp_low.contains("insufficient_scope")
                && r_scp_low.contains("resource_metadata="),
            "got:\n{r_scp}"
        );

        // 7. End-to-end Mcp-Session-Id principal binding on POST /mcp
        let init_body = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}"#;
        let r_init = raw_send(addr, &format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAccept: application/json, text/event-stream\r\nContent-Type: application/json\r\nAuthorization: Bearer {valid_jwt}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{init_body}",
            addr.port(), init_body.len()
        )).await;
        assert!(
            r_init.starts_with("HTTP/1.1 200"),
            "expected 200 on MCP initialize, got:\n{r_init}"
        );
        let sid = r_init
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.eq_ignore_ascii_case("mcp-session-id")
                    .then(|| v.trim().to_string())
            })
            .expect("MCP initialize response must include Mcp-Session-Id header");
        assert!(!sid.is_empty());

        let notif_body = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
        // 7a. Mcp-Session-Id without Authorization -> 401 (session ID is NEVER authentication)
        let r_noauth = raw_send(addr, &format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAccept: application/json, text/event-stream\r\nContent-Type: application/json\r\nMcp-Session-Id: {sid}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{notif_body}",
            addr.port(), notif_body.len()
        )).await;
        assert!(
            r_noauth.starts_with("HTTP/1.1 401"),
            "expected 401 when replaying session without auth, got:\n{r_noauth}"
        );

        // 7b. Mcp-Session-Id replayed by different authenticated principal (bob) -> 403
        let bob_jwt = sign(
            "bob",
            "https://auth.example.internal",
            "https://mcp.example.internal/mcp",
            now + 300,
            "skelly:read",
        );
        let r_hijack = raw_send(addr, &format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAccept: application/json, text/event-stream\r\nContent-Type: application/json\r\nAuthorization: Bearer {bob_jwt}\r\nMcp-Session-Id: {sid}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{notif_body}",
            addr.port(), notif_body.len()
        )).await;
        assert!(
            r_hijack.starts_with("HTTP/1.1 403"),
            "expected 403 on cross-principal Mcp-Session-Id reuse, got:\n{r_hijack}"
        );

        // 7c. Mcp-Session-Id used by legitimate owner (alice) -> 200 or 202
        let r_owner = raw_send(addr, &format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAccept: application/json, text/event-stream\r\nContent-Type: application/json\r\nAuthorization: Bearer {valid_jwt}\r\nMcp-Session-Id: {sid}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{notif_body}",
            addr.port(), notif_body.len()
        )).await;
        assert!(
            r_owner.starts_with("HTTP/1.1 200") || r_owner.starts_with("HTTP/1.1 202"),
            "expected 200/202 for session owner alice, got:\n{r_owner}"
        );

        handle.abort();
    }

    #[tokio::test]
    async fn enforces_max_body_bytes_413_on_mcp_route() {
        let mut opts = base_opts();
        opts.auth_token = Some("body-limit-token".into());
        opts.max_body_bytes = 64;

        let app = build_http_mcp_router(&opts).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let big_body = "x".repeat(128);
        let resp = raw_send(addr, &format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer body-limit-token\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{big_body}",
            addr.port(), big_body.len()
        )).await;
        assert!(
            resp.starts_with("HTTP/1.1 413"),
            "expected 413 Payload Too Large, got:\n{resp}"
        );
        handle.abort();
    }

    #[test]
    fn rate_limit_evicts_oldest_without_clearing_active_bucket() {
        let st = SecurityState {
            allowed_hosts: Arc::new(HashSet::new()),
            auth: AuthMode::Disabled,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            rate_limit_rpm: 1,
            buckets: Arc::new(Mutex::new(HashMap::new())),
            sessions: Arc::new(Mutex::new(HashMap::new())),
            audit_log: None,
            audit_lock: Arc::new(Mutex::new(())),
        };
        // Exhaust hot bucket
        assert!(st.check_rate_limit("hot-attacker"));
        assert!(!st.check_rate_limit("hot-attacker"));
        // Insert oldest dummy key and fill to capacity
        {
            let mut m = st.buckets.lock().unwrap();
            let old = Instant::now() - Duration::from_secs(60);
            for i in 0..MAX_TRACKED_RATE_KEYS {
                m.insert(
                    format!("flood-{i}"),
                    RateBucket {
                        tokens: 1.0,
                        last: old,
                    },
                );
            }
        }
        // New key triggers single-entry oldest eviction, preserving hot-attacker's exhausted bucket
        assert!(st.check_rate_limit("brand-new-key"));
        assert!(
            !st.check_rate_limit("hot-attacker"),
            "hot bucket must not be reset by key flood"
        );
    }
}

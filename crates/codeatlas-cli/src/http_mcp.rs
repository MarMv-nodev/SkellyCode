//! Secure MCP Streamable HTTP server (`codeatlas serve --http`) built on `rmcp` + Axum.
//! Enforces MCP 2025-2026 security requirements:
//! - Loopback (`127.0.0.1`) bind by default; refuses non-loopback without auth token.
//! - Strict `Origin` header validation (HTTP 403) against DNS rebinding attacks.
//! - Constant-time Bearer token authentication (HTTP 401 + WWW-Authenticate) when enabled.

use crate::mcp::CodeAtlasMcp;
use anyhow::{Context, Result, bail};
use axum::{
    Router,
    extract::{Request, State},
    http::{HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
};
use rmcp::transport::streamable_http_server::{
    StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
};
use std::collections::HashSet;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Debug, Clone)]
pub struct HttpMcpOptions {
    pub host: String,
    pub port: u16,
    pub allow_hosts: Vec<String>,
    pub auth_token: Option<String>,
    pub insecure_no_auth: bool,
    pub default_root: Option<PathBuf>,
}

fn is_loopback_host(host: &str) -> bool {
    let h = host.trim().trim_matches(['[', ']']).to_ascii_lowercase();
    if h == "localhost" {
        return true;
    }
    h.parse::<IpAddr>().map(|ip| ip.is_loopback()).unwrap_or(false)
}

/// Constant-time byte-slice comparison to prevent timing side-channels on Bearer tokens.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn extract_origin_host(origin: &str) -> Option<String> {
    let trimmed = origin.trim();
    let rest = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))?;
    let authority = rest.split('/').next()?;
    if authority.starts_with('[') {
        let end = authority.find(']')?;
        return Some(authority[1..end].to_ascii_lowercase());
    }
    let host = authority.split(':').next()?;
    if host.is_empty() {
        None
    } else {
        Some(host.to_ascii_lowercase())
    }
}

#[derive(Clone)]
struct SecurityState {
    allowed_hosts: Arc<HashSet<String>>,
    auth_token: Option<Arc<String>>,
}

async fn security_middleware(
    State(state): State<SecurityState>,
    req: Request,
    next: Next,
) -> Response {
    // 1. Validate Origin header when present (blocks cross-origin browser DNS rebinding)
    if let Some(origin_val) = req.headers().get(header::ORIGIN) {
        let allowed = origin_val
            .to_str()
            .ok()
            .and_then(extract_origin_host)
            .map(|h| state.allowed_hosts.contains(&h))
            .unwrap_or(false);
        if !allowed {
            return (StatusCode::FORBIDDEN, "Forbidden: untrusted Origin header").into_response();
        }
    }

    // 2. Enforce constant-time Bearer token auth when configured
    if let Some(ref expected) = state.auth_token {
        let valid = req
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer ").or_else(|| s.strip_prefix("bearer ")))
            .map(|tok| constant_time_eq(tok.trim().as_bytes(), expected.as_bytes()))
            .unwrap_or(false);
        if !valid {
            let mut resp = (StatusCode::UNAUTHORIZED, "Unauthorized: valid Bearer token required")
                .into_response();
            resp.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static("Bearer"),
            );
            return resp;
        }
    }

    next.run(req).await
}

/// Validates startup security policy (refuses non-loopback without auth unless explicitly overridden).
pub fn validate_http_options(opts: &HttpMcpOptions) -> Result<()> {
    let has_token = opts
        .auth_token
        .as_deref()
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);
    if !is_loopback_host(&opts.host) && !has_token && !opts.insecure_no_auth {
        bail!(
            "refusing to bind MCP HTTP server on non-loopback host '{}' without authentication. Pass --auth-token / CODEATLAS_TOKEN, bind to 127.0.0.1 behind `tailscale serve`, or explicitly pass --insecure-no-auth.",
            opts.host
        );
    }
    Ok(())
}

/// Builds the Axum router with `Origin` anti-DNS-rebinding middleware, constant-time Bearer auth,
/// `/health`, and the `rmcp` `StreamableHttpService` mounted at `/mcp`.
pub fn build_http_mcp_router(opts: &HttpMcpOptions) -> Result<Router> {
    validate_http_options(opts)?;

    let mut allowed_hosts_set: HashSet<String> = HashSet::new();
    for h in ["localhost", "127.0.0.1", "::1"] {
        allowed_hosts_set.insert(h.to_string());
    }
    let clean_bind = opts
        .host
        .trim()
        .trim_matches(['[', ']'])
        .to_ascii_lowercase();
    if !clean_bind.is_empty() && clean_bind != "0.0.0.0" && clean_bind != "::" {
        allowed_hosts_set.insert(clean_bind);
    }
    for h in &opts.allow_hosts {
        let clean = h
            .trim()
            .trim_matches(['[', ']'])
            .split(':')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        if !clean.is_empty() {
            allowed_hosts_set.insert(clean);
        }
    }

    let mut cfg = StreamableHttpServerConfig::default();
    cfg.allowed_hosts = allowed_hosts_set.iter().cloned().collect();
    cfg.json_response = true;

    let default_root = opts.default_root.clone();
    let mcp_service = StreamableHttpService::new(
        move || Ok(CodeAtlasMcp::new(default_root.clone())),
        Arc::new(LocalSessionManager::default()),
        cfg,
    );

    let sec_state = SecurityState {
        allowed_hosts: Arc::new(allowed_hosts_set),
        auth_token: opts
            .auth_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| Arc::new(s.to_string())),
    };

    let router = Router::new()
        .route_service("/mcp", mcp_service)
        .route("/health", get(|| async { "ok" }))
        .layer(middleware::from_fn_with_state(sec_state, security_middleware));

    Ok(router)
}

pub async fn serve_http_mcp(opts: HttpMcpOptions) -> Result<()> {
    let app = build_http_mcp_router(&opts)?;
    let bind_str = format!("{}:{}", opts.host, opts.port);
    let listener = tokio::net::TcpListener::bind(&bind_str)
        .await
        .with_context(|| format!("failed to bind MCP Streamable HTTP server on {bind_str}"))?;
    let addr = listener.local_addr()?;

    eprintln!("CodeAtlas MCP Streamable HTTP listening on http://{addr}/mcp");
    if opts.auth_token.is_some() {
        eprintln!("Auth: Bearer token enabled");
    } else if is_loopback_host(&opts.host) {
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
    use axum::http::StatusCode;
    use tokio::net::TcpListener;

    fn base_opts() -> HttpMcpOptions {
        HttpMcpOptions {
            host: "127.0.0.1".into(),
            port: 0,
            allow_hosts: vec![],
            auth_token: None,
            insecure_no_auth: false,
            default_root: None,
        }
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

        let send_raw = |req_bytes: String| async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            stream.write_all(req_bytes.as_bytes()).await.unwrap();
            let mut buf = Vec::new();
            let _ = tokio::time::timeout(
                std::time::Duration::from_millis(400),
                stream.read_to_end(&mut buf),
            )
            .await;
            String::from_utf8_lossy(&buf).to_string()
        };

        // 1. Untrusted browser Origin -> MUST return 403 Forbidden
        let resp_evil = send_raw(format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: https://evil.attacker.com\r\nAuthorization: Bearer top-secret-bearer\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}",
            addr.port()
        ))
        .await;
        assert!(
            resp_evil.starts_with(&format!("HTTP/1.1 {}", StatusCode::FORBIDDEN.as_u16())),
            "expected 403 Forbidden for evil Origin, got:\n{resp_evil}"
        );

        // 2. Missing Bearer token (no Origin, native client) -> MUST return 401 Unauthorized
        let resp_unauth = send_raw(format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}",
            addr.port()
        ))
        .await;
        assert!(
            resp_unauth.starts_with(&format!("HTTP/1.1 {}", StatusCode::UNAUTHORIZED.as_u16())),
            "expected 401 Unauthorized without Bearer token, got:\n{resp_unauth}"
        );
        assert!(resp_unauth.to_ascii_lowercase().contains("www-authenticate: bearer"));

        // 3. Allowed Tailscale Origin + valid Bearer token -> 200 OK
        let resp_ok = send_raw(format!(
            "GET /health HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: https://mybox.tailnet.ts.net\r\nAuthorization: Bearer top-secret-bearer\r\nConnection: close\r\n\r\n",
            addr.port()
        ))
        .await;
        assert!(
            resp_ok.starts_with("HTTP/1.1 200"),
            "expected 200 OK on /health with valid Origin + Bearer, got:\n{resp_ok}"
        );

        handle.abort();
    }
}

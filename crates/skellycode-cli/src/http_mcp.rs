//! Secure MCP Streamable HTTP server (`skellycode serve --http`) on `rmcp` + Axum:
//! loopback default, Origin anti-DNS-rebinding (403), constant-time Bearer auth (401).

use crate::mcp::{SkellyCodeMcp, canonicalize_allowed_roots};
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
use std::{collections::HashSet, net::IpAddr, path::PathBuf, sync::Arc};

#[derive(Debug, Clone)]
pub struct HttpMcpOptions {
    pub host: String,
    pub port: u16,
    pub allow_hosts: Vec<String>,
    pub auth_token: Option<String>,
    pub insecure_no_auth: bool,
    pub default_root: Option<PathBuf>,
    pub allowed_roots: Vec<PathBuf>,
}

fn is_loopback_host(host: &str) -> bool {
    let h = host.trim().trim_matches(['[', ']']).to_ascii_lowercase();
    h == "localhost" || h.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (&x, &y)| acc | (x ^ y)) == 0
}

fn extract_origin_host(origin: &str) -> Option<String> {
    let t = origin.trim();
    let rest = t.strip_prefix("https://").or_else(|| t.strip_prefix("http://"))?;
    let auth = rest.split('/').next()?;
    if let Some(after) = auth.strip_prefix('[') {
        return Some(after[..after.find(']')?].to_ascii_lowercase());
    }
    let host = auth.split(':').next()?;
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

#[derive(Clone)]
struct SecurityState {
    allowed_hosts: Arc<HashSet<String>>,
    auth_token: Option<Arc<String>>,
}

async fn security_middleware(State(st): State<SecurityState>, req: Request, next: Next) -> Response {
    if let Some(origin) = req.headers().get(header::ORIGIN) {
        let ok = origin
            .to_str().ok()
            .and_then(extract_origin_host)
            .is_some_and(|h| st.allowed_hosts.contains(&h));
        if !ok {
            return (StatusCode::FORBIDDEN, "Forbidden: untrusted Origin header").into_response();
        }
    }
    if let Some(ref expected) = st.auth_token {
        let ok = req.headers().get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer ").or_else(|| s.strip_prefix("bearer ")))
            .is_some_and(|tok| constant_time_eq(tok.trim().as_bytes(), expected.as_bytes()));
        if !ok {
            let mut resp = (StatusCode::UNAUTHORIZED, "Unauthorized: valid Bearer token required").into_response();
            resp.headers_mut().insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
            return resp;
        }
    }
    next.run(req).await
}

pub fn validate_http_options(opts: &HttpMcpOptions) -> Result<()> {
    let has_token = opts.auth_token.as_deref().is_some_and(|s| !s.trim().is_empty());
    if !is_loopback_host(&opts.host) && !has_token && !opts.insecure_no_auth {
        bail!(
            "refusing to bind MCP HTTP server on non-loopback host '{}' without authentication. Pass --auth-token / SKELLYCODE_TOKEN, bind to 127.0.0.1 behind `tailscale serve`, or explicitly pass --insecure-no-auth.",
            opts.host
        );
    }
    if !is_loopback_host(&opts.host) && opts.allowed_roots.is_empty() && opts.default_root.is_none() {
        bail!(
            "refusing to bind MCP HTTP server on non-loopback host '{}' without --allowed-root <DIR> or --root <DIR>.",
            opts.host
        );
    }
    Ok(())
}

pub fn build_http_mcp_router(opts: &HttpMcpOptions) -> Result<Router> {
    validate_http_options(opts)?;
    let raw_roots = if !opts.allowed_roots.is_empty() {
        opts.allowed_roots.clone()
    } else if let Some(ref r) = opts.default_root {
        vec![r.clone()]
    } else {
        vec![std::env::current_dir().context("failed to determine current directory for HTTP sandbox")?]
    };
    let effective_allowed_roots = canonicalize_allowed_roots(&raw_roots)?;

    let mut allowed: HashSet<String> = ["localhost", "127.0.0.1", "::1"].into_iter().map(String::from).collect();
    let bind = opts.host.trim().trim_matches(['[', ']']).to_ascii_lowercase();
    if !bind.is_empty() && bind != "0.0.0.0" && bind != "::" {
        allowed.insert(bind);
    }
    for h in &opts.allow_hosts {
        let clean = h.trim().trim_matches(['[', ']']).split(':').next().unwrap_or("").to_ascii_lowercase();
        if !clean.is_empty() {
            allowed.insert(clean);
        }
    }

    let mut cfg = StreamableHttpServerConfig::default();
    cfg.allowed_hosts = allowed.iter().cloned().collect();
    cfg.json_response = true;

    let default_root = opts.default_root.clone();
    let mcp = StreamableHttpService::new(
        move || Ok(SkellyCodeMcp::with_policy(default_root.clone(), effective_allowed_roots.clone(), true)),
        Arc::new(LocalSessionManager::default()),
        cfg,
    );
    let sec = SecurityState {
        allowed_hosts: Arc::new(allowed),
        auth_token: opts.auth_token.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(|s| Arc::new(s.to_string())),
    };
    Ok(Router::new()
        .route_service("/mcp", mcp)
        .route("/health", get(|| async { "ok" }))
        .layer(middleware::from_fn_with_state(sec, security_middleware)))
}

pub async fn serve_http_mcp(opts: HttpMcpOptions) -> Result<()> {
    let app = build_http_mcp_router(&opts)?;
    let bind = format!("{}:{}", opts.host, opts.port);
    let listener = tokio::net::TcpListener::bind(&bind)
        .await
        .with_context(|| format!("failed to bind MCP Streamable HTTP server on {bind}"))?;
    let addr = listener.local_addr()?;

    eprintln!("SkellyCode MCP Streamable HTTP listening on http://{addr}/mcp");
    if opts.auth_token.is_some() {
        eprintln!("Auth: Bearer token enabled");
    } else if is_loopback_host(&opts.host) {
        eprintln!("Tip (remote/mobile HTTPS over Tailscale): tailscale serve --bg {}", addr.port());
    }
    eprintln!("Press Ctrl+C to stop.");

    axum::serve(listener, app)
        .with_graceful_shutdown(async { let _ = tokio::signal::ctrl_c().await; })
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn base_opts() -> HttpMcpOptions {
        HttpMcpOptions {
            host: "127.0.0.1".into(), port: 0, allow_hosts: vec![],
            auth_token: None, insecure_no_auth: false, default_root: None, allowed_roots: vec![],
        }
    }

    #[test]
    fn refuses_non_loopback_bind_without_auth_token() {
        let mut opts = base_opts();
        opts.host = "0.0.0.0".into();
        let err = validate_http_options(&opts).unwrap_err();
        assert!(err.to_string().contains("auth") || err.to_string().contains("loopback"), "unexpected error: {err}");
        opts.auth_token = Some("s3cr3t-token-123456".into());
        // Non-loopback STILL fails if neither allowed_roots nor default_root is set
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
        let handle = tokio::spawn(async move { let _ = axum::serve(listener, app).await; });

        let send = |req: String| async move {
            let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
            s.write_all(req.as_bytes()).await.unwrap();
            let mut buf = Vec::new();
            let _ = tokio::time::timeout(std::time::Duration::from_millis(400), s.read_to_end(&mut buf)).await;
            String::from_utf8_lossy(&buf).to_string()
        };

        let evil = send(format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: https://evil.attacker.com\r\nAuthorization: Bearer top-secret-bearer\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}",
            addr.port()
        )).await;
        assert!(evil.starts_with(&format!("HTTP/1.1 {}", StatusCode::FORBIDDEN.as_u16())), "got:\n{evil}");

        let unauth = send(format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}",
            addr.port()
        )).await;
        assert!(unauth.starts_with(&format!("HTTP/1.1 {}", StatusCode::UNAUTHORIZED.as_u16())), "got:\n{unauth}");
        assert!(unauth.to_ascii_lowercase().contains("www-authenticate: bearer"));

        let ok = send(format!(
            "GET /health HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: https://mybox.tailnet.ts.net\r\nAuthorization: Bearer top-secret-bearer\r\nConnection: close\r\n\r\n",
            addr.port()
        )).await;
        assert!(ok.starts_with("HTTP/1.1 200"), "got:\n{ok}");
        handle.abort();
    }
}

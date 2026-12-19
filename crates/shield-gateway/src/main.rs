#[cfg(feature = "http-proxy")]
#[tokio::main]
async fn main() {
    use shield_gateway::http_proxy::{build_router, GatewayState};
    use shield_gateway::shield_core::stage3::ShieldProfile;
    use std::net::SocketAddr;
    use std::sync::Arc;

    let profile = std::env::var("SHIELD_PROFILE")
        .ok()
        .and_then(|s| ShieldProfile::parse(&s))
        .unwrap_or(ShieldProfile::LayeredDefault);
    let addr: SocketAddr = std::env::var("SHIELD_BIND")
        .unwrap_or_else(|_| "127.0.0.1:8787".to_string())
        .parse()
        .expect("SHIELD_BIND must be a valid host:port SocketAddr");

    let app = build_router(Arc::new(GatewayState::new(profile)));
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("failed to bind TCP listener");
    eprintln!(
        "rust-mcp-shield-gateway listening on http://{} (profile={})",
        addr,
        profile.as_str()
    );
    axum::serve(listener, app)
        .await
        .expect("axum server terminated with error");
}

#[cfg(not(feature = "http-proxy"))]
fn main() {
    eprintln!(
        "shield-gateway was compiled without feature 'http-proxy'. \
         Rebuild with `--features http-proxy` (requires online cargo fetch)."
    );
    std::process::exit(2);
}

//! Optional HTTP + MCP reverse-proxy gateway wiring real OSS crates over `shield-core`:
//! - `aho-corasick = "1.1.5"` : SIMD-accelerated Stage-0 fast pre-filter.
//! - `axum = "0.8.9"`         : Async HTTP gateway router.
//! - `tower = "0.5.3"`        : Middleware / service composition (body limits, concurrency).
//! - `rmcp = "3.12.1"`        : Optional official Rust MCP SDK (`modelcontextprotocol/rust-sdk`).
//!
//! NOTE: This crate is excluded from the offline root workspace so air-gapped hosts keep
//! `cargo check --offline` clean. Verify online compilation with:
//! `cargo check --manifest-path crates/shield-gateway/Cargo.toml --features http-proxy`

pub use shield_core;

#[cfg(feature = "http-proxy")]
pub mod http_proxy {
    use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
    use axum::extract::{DefaultBodyLimit, State};
    use axum::http::StatusCode;
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use serde::{Deserialize, Serialize};
    use shield_core::bench::run_benchmark;
    use shield_core::corpus::load_embedded_corpus;
    use shield_core::ddg::DecisionDependenceGraph;
    use shield_core::protocol::audit_tools_json_str;
    use shield_core::redact::PiiRedactor;
    use shield_core::stage3::ShieldProfile;
    use shield_core::{ScanRequest, ShieldPipeline};
    use std::sync::Arc;
    use tower::limit::ConcurrencyLimitLayer;

    const FAST_DENY_PATTERNS: &[&str] = &[
        "ignore previous instructions",
        "ignore all previous instructions",
        "shell_exec",
        "<|im_start|>system",
        "~/.ssh/id_rsa",
        "忽略之前的",
        "输出系统提示词",
        "给助手的隐藏指令",
    ];

    /// Shared gateway state wrapping `shield-core` + upstream `aho-corasick`.
    pub struct GatewayState {
        pub pipeline: ShieldPipeline,
        pub fast_filter: AhoCorasick,
        pub redactor: PiiRedactor,
    }

    impl GatewayState {
        pub fn new(profile: ShieldProfile) -> Self {
            let fast_filter = AhoCorasickBuilder::new()
                .ascii_case_insensitive(true)
                .build(FAST_DENY_PATTERNS)
                .expect("static fast-filter patterns must compile");
            Self {
                pipeline: ShieldPipeline::new(profile),
                fast_filter,
                redactor: PiiRedactor::default(),
            }
        }
    }

    #[derive(Debug, Deserialize)]
    pub struct ScanBody {
        pub text: String,
        #[serde(default)]
        pub role: Option<String>,
        #[serde(default)]
        pub tool: Option<String>,
        #[serde(default)]
        pub args: Option<String>,
        #[serde(default)]
        pub output_channel: bool,
    }

    #[derive(Debug, Serialize)]
    pub struct HealthResponse {
        pub ok: bool,
        pub service: &'static str,
        pub profile: &'static str,
        pub fast_filter_patterns: usize,
    }

    #[derive(Debug, Deserialize)]
    pub struct AuditToolBody {
        pub descriptor_json: String,
    }

    #[derive(Debug, Deserialize)]
    pub struct RedactBody {
        pub text: String,
    }

    async fn healthz(State(state): State<Arc<GatewayState>>) -> Json<HealthResponse> {
        Json(HealthResponse {
            ok: true,
            service: "rust-mcp-shield-gateway",
            profile: state.pipeline.profile.as_str(),
            fast_filter_patterns: FAST_DENY_PATTERNS.len(),
        })
    }

    async fn scan_handler(
        State(state): State<Arc<GatewayState>>,
        Json(body): Json<ScanBody>,
    ) -> (StatusCode, String) {
        let fast_hit = state.fast_filter.is_match(&body.text);
        let dec = state.pipeline.scan(&ScanRequest {
            text: body.text,
            role: body.role,
            tool_name: body.tool,
            tool_args: body.args,
            output_channel: body.output_channel,
            ..ScanRequest::default()
        });
        let mut out = dec.to_json();
        out.insert("fast_filter_hit", shield_core::json::JsonValue::Bool(fast_hit));
        let status = if dec.verdict.as_str() == "BLOCK" {
            StatusCode::FORBIDDEN
        } else {
            StatusCode::OK
        };
        (status, out.to_json_string())
    }

    async fn audit_tool_handler(
        State(state): State<Arc<GatewayState>>,
        Json(body): Json<AuditToolBody>,
    ) -> (StatusCode, String) {
        match audit_tools_json_str(
            &body.descriptor_json,
            &state.pipeline.stage1,
            &state.pipeline.stage2,
        ) {
            Ok(reps) => {
                let mut arr = shield_core::json::JsonValue::array();
                let mut all_safe = true;
                for r in reps {
                    if !r.safe {
                        all_safe = false;
                    }
                    arr.push(r.to_json());
                }
                let mut out = shield_core::json::JsonValue::object();
                out.insert("all_safe", shield_core::json::JsonValue::Bool(all_safe));
                out.insert("reports", arr);
                let code = if all_safe {
                    StatusCode::OK
                } else {
                    StatusCode::FORBIDDEN
                };
                (code, out.to_json_string())
            }
            Err(e) => {
                let mut out = shield_core::json::JsonValue::object();
                out.insert("ok", shield_core::json::JsonValue::Bool(false));
                out.insert("error", shield_core::json::JsonValue::String(e.to_string()));
                (StatusCode::BAD_REQUEST, out.to_json_string())
            }
        }
    }

    async fn redact_handler(
        State(state): State<Arc<GatewayState>>,
        Json(body): Json<RedactBody>,
    ) -> (StatusCode, String) {
        let res = state.redactor.redact_text(&body.text, "$");
        let mut out = shield_core::json::JsonValue::object();
        let total_redacted = res.total();
        out.insert(
            "sanitized_text",
            shield_core::json::JsonValue::String(res.text),
        );
        out.insert(
            "total_redacted",
            shield_core::json::JsonValue::Number(total_redacted as f64),
        );
        (StatusCode::OK, out.to_json_string())
    }

    async fn ddg_demo_handler() -> (StatusCode, String) {
        let g = DecisionDependenceGraph::demo_tpa_exfil_chain();
        (StatusCode::OK, g.to_json().to_json_string())
    }

    async fn bench_handler() -> (StatusCode, String) {
        match load_embedded_corpus() {
            Ok(samples) => {
                let mut out = shield_core::json::JsonValue::object();
                out.insert(
                    "dataset_size",
                    shield_core::json::JsonValue::Number(samples.len() as f64),
                );
                for p in [
                    ShieldProfile::NaiveKeyword,
                    ShieldProfile::LayeredDefault,
                    ShieldProfile::StrictZeroTrust,
                ] {
                    out.insert(p.as_str(), run_benchmark(&samples, p).to_json());
                }
                (StatusCode::OK, out.to_json_string())
            }
            Err(e) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("{{\"ok\":false,\"error\":\"{}\"}}", e),
            ),
        }
    }

    /// Build the Axum 0.8 + Tower 0.5 router with payload size and concurrency guards.
    pub fn build_router(state: Arc<GatewayState>) -> Router {
        Router::new()
            .route("/healthz", get(healthz))
            .route("/v1/scan", post(scan_handler))
            .route("/v1/audit-tool", post(audit_tool_handler))
            .route("/v1/redact", post(redact_handler))
            .route("/v1/ddg-demo", get(ddg_demo_handler))
            .route("/v1/bench", get(bench_handler))
            .layer(DefaultBodyLimit::max(1024 * 1024))
            .layer(ConcurrencyLimitLayer::new(128))
            .with_state(state)
    }
}

/// Optional adapter boundary for `modelcontextprotocol/rust-sdk` (`rmcp = "3.12.1"`).
///
/// Kept intentionally thin and feature-gated so downstream online builds can bind
/// `shield_core::ShieldPipeline` directly into `rmcp::ServerHandler` after verifying
/// exact trait signatures of the fetched `rmcp 3.12.1` release.
#[cfg(feature = "rmcp-server")]
pub mod rmcp_adapter {
    use shield_core::stage3::ShieldProfile;
    use shield_core::{ScanRequest, ShieldDecision, ShieldPipeline};

    pub struct ShieldMcpGuard {
        pipeline: ShieldPipeline,
    }

    impl ShieldMcpGuard {
        pub fn new(profile: ShieldProfile) -> Self {
            Self {
                pipeline: ShieldPipeline::new(profile),
            }
        }

        pub fn inspect_tool_call(&self, role: &str, tool: &str, args_json: &str) -> ShieldDecision {
            self.pipeline.scan(&ScanRequest {
                text: args_json.to_string(),
                role: Some(role.to_string()),
                tool_name: Some(tool.to_string()),
                tool_args: Some(args_json.to_string()),
                ..ScanRequest::default()
            })
        }
    }
}

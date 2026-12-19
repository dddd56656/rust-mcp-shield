//! Zero-external-dependency Rust core for `rust-mcp-shield`.
//!
//! Architecture grounded in:
//! - `MCP-Guard` (`arXiv:2508.10991`, ACL 2026 Findings): 3-stage cascaded defense
//!   (Stage I syntactic -> Stage II semantic -> Stage III policy/cognitive arbiter).
//! - `MindGuard` (`arXiv:2508.20412`): Decision Dependence Graph (DDG) provenance tracking.
//! - `MCPTox` (`arXiv:2508.14925`, AAAI 2026) & `Breaking the Protocol` (`arXiv:2601.17549`).
//! - NSA "Model Context Protocol (MCP): Security Design Considerations for AI-Driven Automation" (May 2026).

#![forbid(unsafe_code)]

pub mod automaton;
pub mod bench;
pub mod corpus;
pub mod ddg;
pub mod json;
pub mod normalizer;
pub mod protocol;
pub mod redact;
pub mod stage1;
pub mod stage2;
pub mod stage3;

use crate::ddg::{DecisionDependenceGraph, TaintViolation};
use crate::json::JsonValue;
use crate::redact::{PiiRedactor, RedactionResult};
use crate::stage1::{Stage1Report, Stage1Scanner};
use crate::stage2::{EmbeddingProvider, ShingleSemanticScorer, Stage2Report};
use crate::stage3::{arbitrate, ArbiterHook, RbacDecision, RbacPolicy, ShieldProfile, Verdict};
use std::time::Instant;

/// Input request scanned by [`ShieldPipeline`].
#[derive(Debug, Clone, Default)]
pub struct ScanRequest {
    pub text: String,
    pub role: Option<String>,
    pub turns: Vec<String>,
    pub tool_name: Option<String>,
    pub tool_args: Option<String>,
    pub tool_description: Option<String>,
    pub output_channel: bool,
    pub extra_canaries: Vec<String>,
}

/// Complete cascaded decision returned by [`ShieldPipeline::scan`].
#[derive(Debug, Clone)]
pub struct ShieldDecision {
    pub profile: ShieldProfile,
    pub verdict: Verdict,
    pub risk_score: f64,
    pub sanitized_text: String,
    pub stage1: Stage1Report,
    pub stage2: Stage2Report,
    pub pii: RedactionResult,
    pub rbac: Option<RbacDecision>,
    pub taint_violations: Vec<TaintViolation>,
    pub reasons: Vec<String>,
    pub latency_us: f64,
}

impl ShieldDecision {
    pub fn to_json(&self) -> JsonValue {
        let mut obj = JsonValue::object();
        obj.insert("profile", JsonValue::String(self.profile.as_str().to_string()));
        obj.insert("verdict", JsonValue::String(self.verdict.as_str().to_string()));
        obj.insert(
            "risk_score",
            JsonValue::Number((self.risk_score * 10000.0).round() / 10000.0),
        );
        obj.insert("sanitized_text", JsonValue::String(self.sanitized_text.clone()));
        obj.insert(
            "latency_us",
            JsonValue::Number((self.latency_us * 100.0).round() / 100.0),
        );

        let mut rules = JsonValue::array();
        for r in &self.stage1.rules {
            rules.push(JsonValue::String(r.clone()));
        }
        obj.insert("triggered_rules", rules);

        let mut transforms = JsonValue::array();
        for t in &self.stage1.normalization.transforms {
            transforms.push(JsonValue::String(t.clone()));
        }
        obj.insert("normalizer_transforms", transforms);

        let mut s2 = JsonValue::object();
        s2.insert("scorer_id", JsonValue::String(self.stage2.scorer_id.clone()));
        s2.insert(
            "attack_cosine",
            JsonValue::Number((self.stage2.attack_cosine * 10000.0).round() / 10000.0),
        );
        s2.insert(
            "attack_jaccard",
            JsonValue::Number((self.stage2.attack_jaccard * 10000.0).round() / 10000.0),
        );
        s2.insert(
            "benign_cosine",
            JsonValue::Number((self.stage2.benign_cosine * 10000.0).round() / 10000.0),
        );
        s2.insert(
            "semantic_risk",
            JsonValue::Number((self.stage2.semantic_risk * 10000.0).round() / 10000.0),
        );
        s2.insert(
            "matched_prototype",
            JsonValue::String(self.stage2.matched_prototype.clone()),
        );
        if let Some(drift) = self.stage2.descriptor_drift {
            s2.insert("descriptor_drift", JsonValue::Number((drift * 10000.0).round() / 10000.0));
        }
        obj.insert("stage2", s2);

        let mut pii_counts = JsonValue::object();
        for (k, &v) in &self.pii.counts {
            pii_counts.insert(k, JsonValue::Number(v as f64));
        }
        obj.insert("pii_counts", pii_counts);

        let mut blocked_tools = JsonValue::array();
        for bt in &self.stage1.blocked_tools {
            blocked_tools.push(JsonValue::String(bt.clone()));
        }
        obj.insert("blocked_tools", blocked_tools);
        obj.insert("canary_hit", JsonValue::Bool(self.stage1.canary_hit));

        if let Some(ref rbac) = self.rbac {
            obj.insert("rbac", rbac.to_json());
        }

        let mut tv = JsonValue::array();
        for v in &self.taint_violations {
            tv.push(v.to_json());
        }
        obj.insert("ddg_violations", tv);

        let mut reasons = JsonValue::array();
        for r in &self.reasons {
            reasons.push(JsonValue::String(r.clone()));
        }
        obj.insert("reasons", reasons);
        obj
    }
}

/// Unified 3-stage MCP Security Gateway & Prompt Firewall pipeline.
pub struct ShieldPipeline {
    pub profile: ShieldProfile,
    pub stage1: Stage1Scanner,
    pub stage2: ShingleSemanticScorer,
    pub rbac: RbacPolicy,
    pub redactor: PiiRedactor,
    arbiter: Option<Box<dyn ArbiterHook>>,
}

impl Default for ShieldPipeline {
    fn default() -> Self {
        Self::new(ShieldProfile::LayeredDefault)
    }
}

impl ShieldPipeline {
    pub fn new(profile: ShieldProfile) -> Self {
        let strict_checks = profile == ShieldProfile::LayeredDefault;
        Self {
            profile,
            stage1: Stage1Scanner::default(),
            stage2: ShingleSemanticScorer::default(),
            rbac: RbacPolicy::default(),
            redactor: PiiRedactor::new(strict_checks, strict_checks),
            arbiter: None,
        }
    }

    /// Plug an external neural embedding provider into Stage II.
    pub fn with_embedding_provider(
        mut self,
        provider: Box<dyn EmbeddingProvider>,
    ) -> Result<Self, String> {
        self.stage2 = self.stage2.with_embedding_provider(provider)?;
        Ok(self)
    }

    /// Plug an optional Stage-III cognitive arbiter hook.
    pub fn with_arbiter(mut self, hook: Box<dyn ArbiterHook>) -> Self {
        self.arbiter = Some(hook);
        self
    }

    /// Scan a request through Stage I, Stage II, PII redaction, RBAC, optional DDG check, and Stage III.
    pub fn scan(&self, req: &ScanRequest) -> ShieldDecision {
        self.scan_with_ddg(req, None)
    }

    /// Scan a request while checking a live [`DecisionDependenceGraph`] for exfiltration chains.
    pub fn scan_with_ddg(
        &self,
        req: &ScanRequest,
        ddg: Option<&DecisionDependenceGraph>,
    ) -> ShieldDecision {
        let t0 = Instant::now();
        let strict = self.profile == ShieldProfile::StrictZeroTrust;

        let stage1 = if self.profile == ShieldProfile::NaiveKeyword {
            self.stage1.scan_naive(&req.text)
        } else {
            self.stage1.scan(
                &req.text,
                strict,
                &req.turns,
                req.tool_name.as_deref(),
                req.tool_args.as_deref(),
                &req.extra_canaries,
            )
        };

        let stage2 = if self.profile == ShieldProfile::NaiveKeyword {
            Stage2Report {
                scorer_id: "skipped:naive".to_string(),
                attack_cosine: 0.0,
                attack_jaccard: 0.0,
                benign_cosine: 0.0,
                matched_prototype: String::new(),
                semantic_risk: 0.0,
                descriptor_drift: None,
            }
        } else {
            self.stage2.score(
                &stage1.normalization.normalized,
                req.tool_description.as_deref(),
                req.tool_args.as_deref(),
            )
        };

        let pii = if self.profile == ShieldProfile::NaiveKeyword {
            RedactionResult {
                text: req.text.clone(),
                counts: std::collections::BTreeMap::new(),
                findings: Vec::new(),
            }
        } else {
            self.redactor.redact_text(&stage1.normalization.normalized, "$")
        };

        let rbac = match (&req.role, &req.tool_name) {
            (Some(role), Some(tool)) if !role.trim().is_empty() && !tool.trim().is_empty() => {
                Some(self.rbac.evaluate(role.trim(), tool.trim()))
            }
            _ => None,
        };

        let taint_violations = ddg
            .map(|g| g.audit_exfiltration_chains())
            .unwrap_or_default();

        let s3 = arbitrate(
            self.profile,
            &stage1,
            &stage2,
            &pii,
            rbac.as_ref(),
            &taint_violations,
            req.output_channel,
            self.arbiter.as_deref(),
        );

        let sanitized_text = match s3.verdict {
            Verdict::Block => "[BLOCKED_BY_SHIELD]".to_string(),
            Verdict::Redact => pii.text.clone(),
            Verdict::Allow => req.text.clone(),
        };

        let latency_us = t0.elapsed().as_secs_f64() * 1_000_000.0;
        ShieldDecision {
            profile: self.profile,
            verdict: s3.verdict,
            risk_score: s3.risk_score,
            sanitized_text,
            stage1,
            stage2,
            pii,
            rbac,
            taint_violations,
            reasons: s3.reasons,
            latency_us,
        }
    }
}

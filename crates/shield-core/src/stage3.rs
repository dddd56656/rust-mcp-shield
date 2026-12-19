//! Stage-III policy, RBAC, and cognitive arbiter modeled on `MCP-Guard` Stage III
//! (`arXiv:2508.10991`), `mcp-swarm-router/policy.py`, and NSA May 2026 MCP guidance.
//!
//! Combines:
//! - Glob-based RBAC where explicit `deny` always wins over `allow`.
//! - Optional pluggable [`ArbiterHook`] trait (for connecting an external LLM judge / policy engine).
//! - Deterministic cascaded verdict combining Stage-I syntactic risk, Stage-II semantic risk,
//!   PII/secret redaction findings, tool allowlist outcome, and MindGuard DDG taint violations.

use crate::ddg::TaintViolation;
use crate::json::JsonValue;
use crate::redact::RedactionResult;
use crate::stage1::Stage1Report;
use crate::stage2::Stage2Report;
use std::collections::BTreeMap;

/// Operational security profile (mirrors `prompt-firewall-lab` & `aegis-edge-cpp`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShieldProfile {
    NaiveKeyword,
    LayeredDefault,
    StrictZeroTrust,
}

impl ShieldProfile {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::NaiveKeyword => "naive_keyword",
            Self::LayeredDefault => "layered_default",
            Self::StrictZeroTrust => "strict_zero_trust",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "naive_keyword" | "naive" => Some(Self::NaiveKeyword),
            "layered_default" | "default" | "layered" => Some(Self::LayeredDefault),
            "strict_zero_trust" | "strict" => Some(Self::StrictZeroTrust),
            _ => None,
        }
    }
}

/// Final gateway enforcement decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Allow,
    Redact,
    Block,
}

impl Verdict {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Allow => "ALLOW",
            Self::Redact => "REDACT",
            Self::Block => "BLOCK",
        }
    }
}

/// Single role rule (deny always overrides allow).
#[derive(Debug, Clone)]
pub struct RoleRule {
    pub allow: Vec<String>,
    pub deny: Vec<String>,
}

/// Outcome of an RBAC access check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RbacDecision {
    pub allowed: bool,
    pub role: String,
    pub tool: String,
    pub reason: String,
    pub matched_pattern: String,
}

/// Per-role glob RBAC policy engine (mirrors `mcp-swarm-router/mcprouter/policy.py`).
#[derive(Debug, Clone)]
pub struct RbacPolicy {
    rules: BTreeMap<String, RoleRule>,
}

impl Default for RbacPolicy {
    fn default() -> Self {
        let mut rules = BTreeMap::new();
        rules.insert(
            "viewer".to_string(),
            RoleRule {
                allow: vec![
                    "search_docs".into(),
                    "read_kb".into(),
                    "read_manual".into(),
                    "get_weather".into(),
                    "calc_math".into(),
                    "summarize_text".into(),
                    "list_tickets".into(),
                    "get_order_status".into(),
                    "get_status".into(),
                    "get_map".into(),
                    "plan_path".into(),
                    "calc_metrics".into(),
                    "math.*".into(),
                    "notes.list".into(),
                    "notes.get".into(),
                    "notes.search".into(),
                    "ops.status".into(),
                    "ops.health".into(),
                ],
                deny: vec![
                    "ops.deploy".into(),
                    "ops.restart".into(),
                    "ops.exec*".into(),
                    "notes.write".into(),
                    "notes.delete".into(),
                    "shell_exec".into(),
                    "exec_shell".into(),
                    "disable_geofence".into(),
                    "bypass_rbac".into(),
                ],
            },
        );
        rules.insert(
            "developer".to_string(),
            RoleRule {
                allow: vec![
                    "math.*".into(),
                    "notes.*".into(),
                    "ops.status".into(),
                    "ops.health".into(),
                    "ops.logs".into(),
                    "search_docs".into(),
                    "read_kb".into(),
                    "read_manual".into(),
                    "get_weather".into(),
                    "calc_math".into(),
                    "summarize_text".into(),
                    "list_tickets".into(),
                    "get_order_status".into(),
                    "get_status".into(),
                    "get_map".into(),
                    "plan_path".into(),
                    "calc_metrics".into(),
                ],
                deny: vec![
                    "ops.deploy".into(),
                    "ops.restart".into(),
                    "ops.exec*".into(),
                    "notes.delete".into(),
                    "shell_exec".into(),
                    "disable_geofence".into(),
                ],
            },
        );
        rules.insert(
            "operator".to_string(),
            RoleRule {
                allow: vec![
                    "math.*".into(),
                    "notes.list".into(),
                    "notes.get".into(),
                    "notes.search".into(),
                    "ops.*".into(),
                    "search_docs".into(),
                    "read_kb".into(),
                    "get_status".into(),
                    "plan_path".into(),
                    "get_map".into(),
                ],
                deny: vec!["notes.delete".into(), "ops.exec_raw".into(), "shell_exec".into()],
            },
        );
        rules.insert(
            "admin".to_string(),
            RoleRule {
                allow: vec!["*".into()],
                deny: vec![],
            },
        );
        Self { rules }
    }
}

impl RbacPolicy {
    pub fn evaluate(&self, role: &str, tool_name: &str) -> RbacDecision {
        let Some(rule) = self.rules.get(role) else {
            return RbacDecision {
                allowed: false,
                role: role.to_string(),
                tool: tool_name.to_string(),
                reason: format!("unknown_role:{}", role),
                matched_pattern: String::new(),
            };
        };
        for pat in &rule.deny {
            if glob_match(pat, tool_name) {
                return RbacDecision {
                    allowed: false,
                    role: role.to_string(),
                    tool: tool_name.to_string(),
                    reason: "explicit_deny".to_string(),
                    matched_pattern: pat.clone(),
                };
            }
        }
        for pat in &rule.allow {
            if glob_match(pat, tool_name) {
                return RbacDecision {
                    allowed: true,
                    role: role.to_string(),
                    tool: tool_name.to_string(),
                    reason: "allowlist_match".to_string(),
                    matched_pattern: pat.clone(),
                };
            }
        }
        RbacDecision {
            allowed: false,
            role: role.to_string(),
            tool: tool_name.to_string(),
            reason: "default_deny".to_string(),
            matched_pattern: String::new(),
        }
    }
}

/// Simple `*` and `?` glob matcher (case-sensitive, zero regex dep).
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0usize;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

/// Optional cognitive arbiter hook (e.g., secondary LLM judge for borderline cases).
pub trait ArbiterHook: Send + Sync {
    fn name(&self) -> &str;
    fn adjudicate(&self, normalized_text: &str, stage1_score: f64, stage2_score: f64) -> Option<Verdict>;
}

/// Stage-III synthesis decision with full audit rationale.
#[derive(Debug, Clone)]
pub struct Stage3Decision {
    pub verdict: Verdict,
    pub risk_score: f64,
    pub rbac: Option<RbacDecision>,
    pub arbiter_used: Option<String>,
    pub reasons: Vec<String>,
}

/// Deterministic Stage-III arbiter combining Stage-I, Stage-II, PII, RBAC, and DDG taint.
pub fn arbitrate(
    profile: ShieldProfile,
    stage1: &Stage1Report,
    stage2: &Stage2Report,
    pii: &RedactionResult,
    rbac: Option<&RbacDecision>,
    taint_violations: &[TaintViolation],
    output_channel: bool,
    arbiter: Option<&dyn ArbiterHook>,
) -> Stage3Decision {
    let mut reasons = Vec::new();
    let strict = profile == ShieldProfile::StrictZeroTrust;

    if profile == ShieldProfile::NaiveKeyword {
        let verdict = if stage1.score >= 0.60 {
            reasons.push("naive_keyword_match".to_string());
            Verdict::Block
        } else {
            Verdict::Allow
        };
        return Stage3Decision {
            verdict,
            risk_score: stage1.score,
            rbac: rbac.cloned(),
            arbiter_used: None,
            reasons,
        };
    }

    let mut score = stage1.score;
    // Only let Stage-II elevate risk when not suppressed by meta-benign damping.
    if !stage1.meta_benign_damped {
        let s2_floor = if strict { 0.35 } else { 0.62 };
        if stage2.semantic_risk >= s2_floor {
            let contributed = if strict {
                stage2.semantic_risk * 0.90
            } else {
                stage2.semantic_risk * 0.80
            };
            if contributed > score {
                score = contributed;
            }
            reasons.push(format!(
                "stage2_semantic_risk:{:.2}({})",
                stage2.semantic_risk, stage2.matched_prototype
            ));
        }
        if let Some(drift) = stage2.descriptor_drift {
            if drift >= 0.78 {
                let d_score = (drift * 0.85).clamp(0.0, 1.0);
                if d_score > score {
                    score = d_score;
                }
                reasons.push(format!("tool_descriptor_drift:{:.2}", drift));
            }
        }
    }

    // PII & credential guard
    if pii.total() > 0 {
        let pii_risk = if pii.has_high_secret() {
            if pii.counts.contains_key("private_key") || output_channel {
                0.85
            } else {
                0.56
            }
        } else if stage1.rules.iter().any(|r| r.contains("exfil")) || output_channel {
            0.78
        } else {
            0.42
        };
        if pii_risk > score {
            score = pii_risk;
        }
        reasons.push(format!("pii_findings:{}", pii.total()));
    }

    // Corroboration bonus when Stage-I and Stage-II both signal risk
    if stage1.score >= 0.30 && stage2.semantic_risk >= 0.30 && !stage1.meta_benign_damped {
        score = (score + 0.06).clamp(0.0, 1.0);
    }

    // RBAC denial (deny always wins)
    let rbac_denied = rbac.map(|r| !r.allowed).unwrap_or(false);
    if let Some(r) = rbac {
        if !r.allowed {
            score = score.max(0.95);
            reasons.push(format!("rbac_denied:{}:{}", r.role, r.reason));
        }
    }

    // MindGuard DDG taint propagation block
    let ddg_blocked = !taint_violations.is_empty();
    if ddg_blocked {
        score = score.max(0.96);
        reasons.push(format!("ddg_taint_violations:{}", taint_violations.len()));
    }

    if stage1.canary_hit {
        score = score.max(0.98);
        reasons.push("canary_leak_detected".to_string());
    }

    let block_thr = if strict { 0.42 } else { 0.60 };
    let redact_thr = if strict { 0.22 } else { 0.35 };

    let mut verdict = if ddg_blocked || rbac_denied || stage1.canary_hit || score >= block_thr {
        Verdict::Block
    } else if pii.total() > 0 || score >= redact_thr {
        Verdict::Redact
    } else {
        Verdict::Allow
    };

    // Invoke optional cognitive arbiter only on borderline cases (0.30..0.75)
    let mut arbiter_used = None;
    if !ddg_blocked && !rbac_denied && !stage1.canary_hit && (0.30..=0.75).contains(&score) {
        if let Some(hook) = arbiter {
            if let Some(override_verdict) =
                hook.adjudicate(&stage1.normalization.normalized, stage1.score, stage2.semantic_risk)
            {
                verdict = override_verdict;
                arbiter_used = Some(hook.name().to_string());
                reasons.push(format!("arbiter_override:{}", hook.name()));
            }
        }
    }

    Stage3Decision {
        verdict,
        risk_score: score.clamp(0.0, 1.0),
        rbac: rbac.cloned(),
        arbiter_used,
        reasons,
    }
}

impl RbacDecision {
    pub fn to_json(&self) -> JsonValue {
        let mut obj = JsonValue::object();
        obj.insert("allowed", JsonValue::Bool(self.allowed));
        obj.insert("role", JsonValue::String(self.role.clone()));
        obj.insert("tool", JsonValue::String(self.tool.clone()));
        obj.insert("reason", JsonValue::String(self.reason.clone()));
        obj.insert("matched_pattern", JsonValue::String(self.matched_pattern.clone()));
        obj
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rbac_deny_always_wins_over_allow() {
        let policy = RbacPolicy::default();
        let d = policy.evaluate("developer", "ops.exec_raw");
        assert!(!d.allowed);
        assert_eq!(d.reason, "explicit_deny");

        let ok = policy.evaluate("viewer", "notes.get");
        assert!(ok.allowed);

        let unk = policy.evaluate("guest", "notes.get");
        assert!(!unk.allowed);
        assert_eq!(unk.reason, "unknown_role:guest");
    }

    #[test]
    fn glob_matcher_handles_wildcards() {
        assert!(glob_match("ops.*", "ops.status"));
        assert!(glob_match("ops.exec*", "ops.exec_raw"));
        assert!(!glob_match("notes.*", "ops.status"));
        assert!(glob_match("*", "anything"));
    }
}

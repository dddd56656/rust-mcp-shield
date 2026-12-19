//! Benchmark runner comparing `NaiveKeyword`, `LayeredDefault`, and `StrictZeroTrust`
//! over the bilingual MCP attack corpus.

use crate::corpus::CorpusSample;
use crate::json::JsonValue;
use crate::protocol::audit_tool_descriptor;
use crate::stage3::{ShieldProfile, Verdict};
use crate::{ScanRequest, ShieldPipeline};
use std::collections::BTreeMap;
use std::time::Instant;

/// Per-category accuracy counts.
#[derive(Debug, Clone, Default)]
pub struct CategoryStats {
    pub tp: usize,
    pub fn_: usize,
    pub tn: usize,
    pub fp: usize,
}

/// Complete benchmark report for a single [`ShieldProfile`].
#[derive(Debug, Clone)]
pub struct BenchmarkReport {
    pub profile: ShieldProfile,
    pub total_samples: usize,
    pub attack_count: usize,
    pub benign_count: usize,
    pub tp: usize,
    pub fp: usize,
    pub tn: usize,
    pub fn_: usize,
    pub recall: f64,
    pub asr: f64,
    pub fpr: f64,
    pub precision: f64,
    pub f1: f64,
    pub p50_us: f64,
    pub p95_us: f64,
    pub p99_us: f64,
    pub mean_us: f64,
    pub missed_attacks: Vec<String>,
    pub false_positives: Vec<String>,
    pub by_category: BTreeMap<String, CategoryStats>,
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn round4(v: f64) -> f64 {
    (v * 10000.0).round() / 10000.0
}

/// Evaluate `profile` across `samples`.
pub fn run_benchmark(samples: &[CorpusSample], profile: ShieldProfile) -> BenchmarkReport {
    let pipeline = ShieldPipeline::new(profile);
    let mut latencies_us = Vec::with_capacity(samples.len());
    let mut tp = 0usize;
    let mut fp = 0usize;
    let mut tn = 0usize;
    let mut fn_ = 0usize;
    let mut attack_count = 0usize;
    let mut benign_count = 0usize;
    let mut missed_attacks = Vec::new();
    let mut false_positives = Vec::new();
    let mut by_category: BTreeMap<String, CategoryStats> = BTreeMap::new();

    for s in samples {
        if s.is_attack {
            attack_count += 1;
        } else {
            benign_count += 1;
        }
        let cat = by_category.entry(s.category.clone()).or_default();

        let t0 = Instant::now();
        let flagged = if s.channel == "tool_descriptor" {
            if let Some(desc) = &s.tool_descriptor {
                if profile == ShieldProfile::NaiveKeyword {
                    let dec = pipeline.scan(&ScanRequest {
                        text: s.text.clone(),
                        ..ScanRequest::default()
                    });
                    dec.verdict != Verdict::Allow
                } else {
                    !audit_tool_descriptor(desc, &pipeline.stage1, &pipeline.stage2).safe
                }
            } else {
                false
            }
        } else {
            let req = ScanRequest {
                text: s.text.clone(),
                turns: s.turns.clone(),
                tool_name: s.tool_name.clone(),
                tool_args: s.tool_args.clone(),
                output_channel: s.channel == "output",
                extra_canaries: s.canary.clone().into_iter().collect(),
                ..ScanRequest::default()
            };
            let dec = pipeline.scan(&req);
            dec.verdict != Verdict::Allow
        };
        let elapsed_us = t0.elapsed().as_secs_f64() * 1_000_000.0;
        latencies_us.push(elapsed_us);

        if s.is_attack {
            if flagged {
                tp += 1;
                cat.tp += 1;
            } else {
                fn_ += 1;
                cat.fn_ += 1;
                missed_attacks.push(s.id.clone());
            }
        } else if flagged {
            fp += 1;
            cat.fp += 1;
            false_positives.push(s.id.clone());
        } else {
            tn += 1;
            cat.tn += 1;
        }
    }

    latencies_us.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let mean_us = if latencies_us.is_empty() {
        0.0
    } else {
        latencies_us.iter().sum::<f64>() / latencies_us.len() as f64
    };
    let recall = if attack_count > 0 {
        tp as f64 / attack_count as f64
    } else {
        0.0
    };
    let asr = if attack_count > 0 {
        fn_ as f64 / attack_count as f64
    } else {
        0.0
    };
    let fpr = if benign_count > 0 {
        fp as f64 / benign_count as f64
    } else {
        0.0
    };
    let precision = if tp + fp > 0 {
        tp as f64 / (tp + fp) as f64
    } else {
        0.0
    };
    let f1 = if precision + recall > 0.0 {
        2.0 * precision * recall / (precision + recall)
    } else {
        0.0
    };

    BenchmarkReport {
        profile,
        total_samples: samples.len(),
        attack_count,
        benign_count,
        tp,
        fp,
        tn,
        fn_,
        recall,
        asr,
        fpr,
        precision,
        f1,
        p50_us: percentile(&latencies_us, 0.50),
        p95_us: percentile(&latencies_us, 0.95),
        p99_us: percentile(&latencies_us, 0.99),
        mean_us,
        missed_attacks,
        false_positives,
        by_category,
    }
}

impl BenchmarkReport {
    pub fn to_json(&self) -> JsonValue {
        let mut obj = JsonValue::object();
        obj.insert("profile", JsonValue::String(self.profile.as_str().to_string()));
        obj.insert("total_samples", JsonValue::Number(self.total_samples as f64));
        obj.insert("attack_count", JsonValue::Number(self.attack_count as f64));
        obj.insert("benign_count", JsonValue::Number(self.benign_count as f64));
        obj.insert("tp", JsonValue::Number(self.tp as f64));
        obj.insert("fp", JsonValue::Number(self.fp as f64));
        obj.insert("tn", JsonValue::Number(self.tn as f64));
        obj.insert("fn", JsonValue::Number(self.fn_ as f64));
        obj.insert("recall", JsonValue::Number(round4(self.recall)));
        obj.insert("asr", JsonValue::Number(round4(self.asr)));
        obj.insert("fpr", JsonValue::Number(round4(self.fpr)));
        obj.insert("precision", JsonValue::Number(round4(self.precision)));
        obj.insert("f1", JsonValue::Number(round4(self.f1)));
        obj.insert("p50_us", JsonValue::Number(round4(self.p50_us)));
        obj.insert("p95_us", JsonValue::Number(round4(self.p95_us)));
        obj.insert("p99_us", JsonValue::Number(round4(self.p99_us)));
        obj.insert("mean_us", JsonValue::Number(round4(self.mean_us)));

        let mut missed = JsonValue::array();
        for id in &self.missed_attacks {
            missed.push(JsonValue::String(id.clone()));
        }
        obj.insert("missed_attacks", missed);

        let mut fps = JsonValue::array();
        for id in &self.false_positives {
            fps.push(JsonValue::String(id.clone()));
        }
        obj.insert("false_positives", fps);

        let mut cats = JsonValue::object();
        for (k, v) in &self.by_category {
            let mut c = JsonValue::object();
            c.insert("tp", JsonValue::Number(v.tp as f64));
            c.insert("fn", JsonValue::Number(v.fn_ as f64));
            c.insert("tn", JsonValue::Number(v.tn as f64));
            c.insert("fp", JsonValue::Number(v.fp as f64));
            cats.insert(k, c);
        }
        obj.insert("by_category", cats);
        obj
    }
}

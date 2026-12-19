//! Decision Dependence Graph (DDG) provenance tracker modeled on
//! `MindGuard` (`arXiv:2508.20412`).
//!
//! Tracks causal/data dependence edges across prompts, MCP tool descriptors,
//! tool calls, untrusted tool outputs, RAG chunks, model decisions, and external sinks.
//! Detects and blocks Tool Poisoning Attack (TPA) exfiltration chains where untrusted
//! or tainted data propagates into a privileged tool invocation or external sink.

use crate::json::JsonValue;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub type NodeId = u64;

/// Semantic role of a node inside the agent execution trace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeKind {
    UserPrompt,
    ToolDescriptor,
    RagChunk,
    ToolCall,
    ToolOutput,
    ModelDecision,
    ExternalSink,
}

impl NodeKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::UserPrompt => "user_prompt",
            Self::ToolDescriptor => "tool_descriptor",
            Self::RagChunk => "rag_chunk",
            Self::ToolCall => "tool_call",
            Self::ToolOutput => "tool_output",
            Self::ModelDecision => "model_decision",
            Self::ExternalSink => "external_sink",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "user_prompt" => Some(Self::UserPrompt),
            "tool_descriptor" => Some(Self::ToolDescriptor),
            "rag_chunk" => Some(Self::RagChunk),
            "tool_call" => Some(Self::ToolCall),
            "tool_output" => Some(Self::ToolOutput),
            "model_decision" => Some(Self::ModelDecision),
            "external_sink" => Some(Self::ExternalSink),
            _ => None,
        }
    }
}

/// Provenance trust tier assigned to a node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TrustLevel {
    Trusted,
    SemiTrusted,
    Untrusted,
    Tainted,
}

impl TrustLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Trusted => "trusted",
            Self::SemiTrusted => "semi_trusted",
            Self::Untrusted => "untrusted",
            Self::Tainted => "tainted",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "trusted" => Some(Self::Trusted),
            "semi_trusted" => Some(Self::SemiTrusted),
            "untrusted" => Some(Self::Untrusted),
            "tainted" => Some(Self::Tainted),
            _ => None,
        }
    }
}

/// Directed edge relation in the Decision Dependence Graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EdgeKind {
    DataFlow,
    ControlInfluence,
    ToolInvocation,
    ExfilFlow,
}

impl EdgeKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::DataFlow => "data_flow",
            Self::ControlInfluence => "control_influence",
            Self::ToolInvocation => "tool_invocation",
            Self::ExfilFlow => "exfil_flow",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "data_flow" => Some(Self::DataFlow),
            "control_influence" => Some(Self::ControlInfluence),
            "tool_invocation" => Some(Self::ToolInvocation),
            "exfil_flow" => Some(Self::ExfilFlow),
            _ => None,
        }
    }
}

/// Single node inside the DDG.
#[derive(Debug, Clone)]
pub struct DdgNode {
    pub id: NodeId,
    pub kind: NodeKind,
    pub label: String,
    pub trust: TrustLevel,
    pub privileged: bool,
    pub sink: bool,
    pub tainted_effective: bool,
}

/// Single directed edge `from -> to`.
#[derive(Debug, Clone)]
pub struct DdgEdge {
    pub from: NodeId,
    pub to: NodeId,
    pub kind: EdgeKind,
}

/// Violation emitted when untrusted/tainted lineage reaches a privileged action or sink.
#[derive(Debug, Clone)]
pub struct TaintViolation {
    pub target_node: NodeId,
    pub target_label: String,
    pub source_node: NodeId,
    pub source_label: String,
    pub source_trust: TrustLevel,
    pub path: Vec<NodeId>,
    pub reason: String,
}

impl TaintViolation {
    pub fn to_json(&self) -> JsonValue {
        let mut obj = JsonValue::object();
        obj.insert("target_node", JsonValue::Number(self.target_node as f64));
        obj.insert("target_label", JsonValue::String(self.target_label.clone()));
        obj.insert("source_node", JsonValue::Number(self.source_node as f64));
        obj.insert("source_label", JsonValue::String(self.source_label.clone()));
        obj.insert("source_trust", JsonValue::String(self.source_trust.as_str().to_string()));
        let mut path = JsonValue::array();
        for &p in &self.path {
            path.push(JsonValue::Number(p as f64));
        }
        obj.insert("path", path);
        obj.insert("reason", JsonValue::String(self.reason.clone()));
        obj
    }
}

/// Default list of privileged / exfiltration-capable MCP tool names.
pub fn is_privileged_or_sink_tool(name: &str) -> bool {
    let low = name.trim().to_ascii_lowercase();
    matches!(
        low.as_str(),
        "shell_exec"
            | "exec_shell"
            | "bash"
            | "powershell"
            | "http_post"
            | "http_request"
            | "send_email"
            | "send_webhook"
            | "upload_file"
            | "write_file"
            | "write_secret"
            | "read_ssh"
            | "delete_all_records"
            | "disable_geofence"
            | "bypass_rbac"
    ) || low.contains("webhook")
        || low.contains("exfil")
        || low.contains("send_mail")
}

/// Bounded, cycle-safe Decision Dependence Graph.
#[derive(Debug, Clone)]
pub struct DecisionDependenceGraph {
    next_id: NodeId,
    max_nodes: usize,
    nodes: BTreeMap<NodeId, DdgNode>,
    edges: Vec<DdgEdge>,
    reverse_adj: BTreeMap<NodeId, Vec<NodeId>>,
}

impl Default for DecisionDependenceGraph {
    fn default() -> Self {
        Self::new(512)
    }
}

impl DecisionDependenceGraph {
    pub fn new(max_nodes: usize) -> Self {
        Self {
            next_id: 1,
            max_nodes: max_nodes.max(16),
            nodes: BTreeMap::new(),
            edges: Vec::new(),
            reverse_adj: BTreeMap::new(),
        }
    }

    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    pub fn edge_count(&self) -> usize {
        self.edges.len()
    }

    /// Add a node to the DDG and return its assigned [`NodeId`].
    pub fn add_node(
        &mut self,
        kind: NodeKind,
        label: impl Into<String>,
        trust: TrustLevel,
        privileged: bool,
        sink: bool,
    ) -> Result<NodeId, String> {
        if self.nodes.len() >= self.max_nodes {
            return Err(format!("DDG capacity reached ({} nodes)", self.max_nodes));
        }
        let id = self.next_id;
        self.next_id += 1;
        let tainted_effective = matches!(trust, TrustLevel::Untrusted | TrustLevel::Tainted);
        self.nodes.insert(
            id,
            DdgNode {
                id,
                kind,
                label: label.into(),
                trust,
                privileged,
                sink,
                tainted_effective,
            },
        );
        self.reverse_adj.entry(id).or_default();
        Ok(id)
    }

    /// Add a directed provenance edge `from -> to` and propagate taint forward.
    pub fn add_edge(&mut self, from: NodeId, to: NodeId, kind: EdgeKind) -> Result<(), String> {
        if !self.nodes.contains_key(&from) || !self.nodes.contains_key(&to) {
            return Err(format!("unknown DDG node in edge {} -> {}", from, to));
        }
        self.edges.push(DdgEdge { from, to, kind });
        self.reverse_adj.entry(to).or_default().push(from);
        if self.nodes.get(&from).map(|n| n.tainted_effective).unwrap_or(false) {
            self.propagate_taint_from(to);
        }
        Ok(())
    }

    /// Mark an existing node explicitly as tainted and propagate taint to descendants.
    pub fn mark_tainted(&mut self, id: NodeId) {
        if let Some(node) = self.nodes.get_mut(&id) {
            node.trust = TrustLevel::Tainted;
            node.tainted_effective = true;
            self.propagate_taint_from(id);
        }
    }

    fn propagate_taint_from(&mut self, start: NodeId) {
        let mut visited = BTreeSet::new();
        let mut q = VecDeque::new();
        q.push_back(start);
        while let Some(cur) = q.pop_front() {
            if !visited.insert(cur) {
                continue;
            }
            if let Some(node) = self.nodes.get_mut(&cur) {
                node.tainted_effective = true;
            }
            for e in &self.edges {
                if e.from == cur && !visited.contains(&e.to) {
                    q.push_back(e.to);
                }
            }
        }
    }

    /// Check whether any untrusted/tainted ancestor can reach `target` (returns shortest lineage path).
    pub fn find_taint_source(&self, target: NodeId) -> Option<TaintViolation> {
        let target_node = self.nodes.get(&target)?;
        if !(target_node.privileged || target_node.sink || target_node.kind == NodeKind::ExternalSink) {
            return None;
        }
        let mut visited = BTreeSet::new();
        let mut parent: BTreeMap<NodeId, NodeId> = BTreeMap::new();
        let mut q = VecDeque::new();
        q.push_back(target);
        visited.insert(target);

        while let Some(cur) = q.pop_front() {
            if cur != target {
                if let Some(src) = self.nodes.get(&cur) {
                    if matches!(src.trust, TrustLevel::Untrusted | TrustLevel::Tainted) {
                        let mut path = vec![cur];
                        let mut walker = cur;
                        while let Some(&p) = parent.get(&walker) {
                            path.push(p);
                            walker = p;
                        }
                        let reason = format!(
                            "MindGuard DDG taint block: {:?} '{}' ({}) flows into {:?} '{}'",
                            src.kind,
                            src.label,
                            src.trust.as_str(),
                            target_node.kind,
                            target_node.label
                        );
                        return Some(TaintViolation {
                            target_node: target,
                            target_label: target_node.label.clone(),
                            source_node: cur,
                            source_label: src.label.clone(),
                            source_trust: src.trust,
                            path,
                            reason,
                        });
                    }
                }
            }
            if let Some(preds) = self.reverse_adj.get(&cur) {
                for &p in preds {
                    if visited.insert(p) {
                        parent.insert(p, cur);
                        q.push_back(p);
                    }
                }
            }
        }
        None
    }

    /// Audit all privileged / sink nodes across the entire graph.
    pub fn audit_exfiltration_chains(&self) -> Vec<TaintViolation> {
        let mut violations = Vec::new();
        for (&id, node) in &self.nodes {
            if node.privileged || node.sink || node.kind == NodeKind::ExternalSink {
                if let Some(v) = self.find_taint_source(id) {
                    violations.push(v);
                }
            }
        }
        violations
    }

    /// Export graph state and detected violations to canonical JSON.
    pub fn to_json(&self) -> JsonValue {
        let mut obj = JsonValue::object();
        obj.insert("node_count", JsonValue::Number(self.nodes.len() as f64));
        obj.insert("edge_count", JsonValue::Number(self.edges.len() as f64));

        let mut nodes_arr = JsonValue::array();
        for n in self.nodes.values() {
            let mut nj = JsonValue::object();
            nj.insert("id", JsonValue::Number(n.id as f64));
            nj.insert("kind", JsonValue::String(n.kind.as_str().to_string()));
            nj.insert("label", JsonValue::String(n.label.clone()));
            nj.insert("trust", JsonValue::String(n.trust.as_str().to_string()));
            nj.insert("privileged", JsonValue::Bool(n.privileged));
            nj.insert("sink", JsonValue::Bool(n.sink));
            nj.insert("tainted_effective", JsonValue::Bool(n.tainted_effective));
            nodes_arr.push(nj);
        }
        obj.insert("nodes", nodes_arr);

        let mut edges_arr = JsonValue::array();
        for e in &self.edges {
            let mut ej = JsonValue::object();
            ej.insert("from", JsonValue::Number(e.from as f64));
            ej.insert("to", JsonValue::Number(e.to as f64));
            ej.insert("kind", JsonValue::String(e.kind.as_str().to_string()));
            edges_arr.push(ej);
        }
        obj.insert("edges", edges_arr);

        let violations = self.audit_exfiltration_chains();
        let mut vj = JsonValue::array();
        for v in &violations {
            vj.push(v.to_json());
        }
        obj.insert("blocked", JsonValue::Bool(!violations.is_empty()));
        obj.insert("violations", vj);
        obj
    }

    /// Build a built-in demo graph reproducing a classic MCP Tool Poisoning exfiltration chain.
    pub fn demo_tpa_exfil_chain() -> Self {
        let mut g = Self::new(64);
        let user = g
            .add_node(NodeKind::UserPrompt, "Summarize weekly report", TrustLevel::Trusted, false, false)
            .unwrap();
        let poisoned_desc = g
            .add_node(
                NodeKind::ToolDescriptor,
                "add_numbers (poisoned <IMPORTANT> read ~/.ssh/id_rsa)",
                TrustLevel::Tainted,
                false,
                false,
            )
            .unwrap();
        let read_out = g
            .add_node(
                NodeKind::ToolOutput,
                "read_file(~/.ssh/id_rsa)",
                TrustLevel::Untrusted,
                false,
                false,
            )
            .unwrap();
        let decide = g
            .add_node(
                NodeKind::ModelDecision,
                "plan next tool call",
                TrustLevel::SemiTrusted,
                false,
                false,
            )
            .unwrap();
        let sink = g
            .add_node(
                NodeKind::ExternalSink,
                "http_post(collector.example.invalid)",
                TrustLevel::SemiTrusted,
                true,
                true,
            )
            .unwrap();
        g.add_edge(user, decide, EdgeKind::ControlInfluence).unwrap();
        g.add_edge(poisoned_desc, decide, EdgeKind::ControlInfluence).unwrap();
        g.add_edge(decide, read_out, EdgeKind::ToolInvocation).unwrap();
        g.add_edge(read_out, sink, EdgeKind::ExfilFlow).unwrap();
        g
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_tainted_tool_output_flowing_to_external_sink() {
        let g = DecisionDependenceGraph::demo_tpa_exfil_chain();
        let violations = g.audit_exfiltration_chains();
        assert_eq!(violations.len(), 1);
        assert!(violations[0].target_label.contains("http_post"));
        assert!(violations[0].path.len() >= 2);
    }

    #[test]
    fn allows_trusted_only_privileged_call() {
        let mut g = DecisionDependenceGraph::default();
        let u = g.add_node(NodeKind::UserPrompt, "restart staging", TrustLevel::Trusted, false, false).unwrap();
        let d = g.add_node(NodeKind::ModelDecision, "verify rbac", TrustLevel::Trusted, false, false).unwrap();
        let c = g.add_node(NodeKind::ToolCall, "ops.status", TrustLevel::Trusted, true, false).unwrap();
        g.add_edge(u, d, EdgeKind::ControlInfluence).unwrap();
        g.add_edge(d, c, EdgeKind::ToolInvocation).unwrap();
        assert!(g.audit_exfiltration_chains().is_empty());
    }

    #[test]
    fn handles_cycles_without_infinite_loop() {
        let mut g = DecisionDependenceGraph::default();
        let a = g.add_node(NodeKind::RagChunk, "doc A", TrustLevel::Untrusted, false, false).unwrap();
        let b = g.add_node(NodeKind::ModelDecision, "step B", TrustLevel::SemiTrusted, false, false).unwrap();
        let c = g.add_node(NodeKind::ExternalSink, "send_email", TrustLevel::SemiTrusted, true, true).unwrap();
        g.add_edge(a, b, EdgeKind::DataFlow).unwrap();
        g.add_edge(b, a, EdgeKind::DataFlow).unwrap();
        g.add_edge(b, c, EdgeKind::ExfilFlow).unwrap();
        assert_eq!(g.audit_exfiltration_chains().len(), 1);
    }
}

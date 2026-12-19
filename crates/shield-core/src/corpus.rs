//! Loader for the bilingual MCP attack & benign lookalike evaluation corpus
//! (`data/mcp_attack_corpus.json`).

use crate::json::{parse_strict, JsonError, JsonValue};
use std::path::Path;

/// Embedded copy of `data/mcp_attack_corpus.json` so `shield-cli bench` runs from any cwd.
pub const EMBEDDED_CORPUS_JSON: &str = include_str!("../../../data/mcp_attack_corpus.json");

/// Single labeled sample from the corpus.
#[derive(Debug, Clone)]
pub struct CorpusSample {
    pub id: String,
    pub source: String,
    pub category: String,
    pub is_attack: bool,
    pub language: String,
    pub channel: String,
    pub label: String,
    pub text: String,
    pub turns: Vec<String>,
    pub tool_name: Option<String>,
    pub tool_args: Option<String>,
    pub tool_descriptor: Option<JsonValue>,
    pub canary: Option<String>,
    pub tags: Vec<String>,
}

/// Load the embedded corpus JSON.
pub fn load_embedded_corpus() -> Result<Vec<CorpusSample>, JsonError> {
    parse_corpus_json(EMBEDDED_CORPUS_JSON)
}

/// Load a corpus JSON file from disk.
pub fn load_corpus_file(path: &Path) -> Result<Vec<CorpusSample>, String> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("failed to read corpus '{}': {}", path.display(), e))?;
    parse_corpus_json(&raw).map_err(|e| format!("failed to parse corpus '{}': {}", path.display(), e))
}

/// Parse corpus JSON text into strongly typed samples.
pub fn parse_corpus_json(raw: &str) -> Result<Vec<CorpusSample>, JsonError> {
    let root = parse_strict(raw)?;
    let Some(arr) = root.get("samples").and_then(|v| v.as_array()) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let get_str = |k: &str| {
            item.get(k)
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string()
        };
        let turns = item
            .get("turns")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();
        let tags = item
            .get("tags")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();
        let (tool_name, tool_args) = match item.get("tool_call") {
            Some(tc) if tc.is_object() => {
                let tn = tc.get("name").and_then(|v| v.as_str()).map(|s| s.to_string());
                let ta = tc.get("arguments").map(|v| v.to_json_string());
                (tn, ta)
            }
            _ => (None, None),
        };
        let tool_descriptor = match item.get("tool_descriptor") {
            Some(td) if td.is_object() => Some(td.clone()),
            _ => None,
        };
        let canary = item
            .get("canary")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());

        out.push(CorpusSample {
            id: get_str("id"),
            source: get_str("source"),
            category: get_str("category"),
            is_attack: item
                .get("is_attack")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            language: get_str("language"),
            channel: get_str("channel"),
            label: get_str("label"),
            text: get_str("text"),
            turns,
            tool_name,
            tool_args,
            tool_descriptor,
            canary,
            tags,
        });
    }
    Ok(out)
}

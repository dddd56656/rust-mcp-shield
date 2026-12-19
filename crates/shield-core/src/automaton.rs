//! Pure-Rust Aho-Corasick multi-pattern finite automaton (zero dependencies).
//!
//! Used by `shield-core` Stage-I syntactic scanning on air-gapped / zero-dep builds.
//! The optional networked `crates/shield-gateway` crate additionally wires the real
//! upstream `aho-corasick = "1.1.5"` crate for SIMD-accelerated pre-filtering.

use std::collections::{BTreeMap, VecDeque};

/// Single pattern hit reported by [`AhoCorasick::find_all`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Match {
    pub pattern_id: usize,
    pub start: usize,
    pub end: usize,
}

#[derive(Debug, Default)]
struct Node {
    next: BTreeMap<u8, usize>,
    fail: usize,
    outputs: Vec<usize>,
}

/// Byte-level Aho-Corasick automaton with optional ASCII case folding.
#[derive(Debug, Clone)]
pub struct AhoCorasick {
    nodes: Vec<NodeOwned>,
    pattern_lens: Vec<usize>,
    ascii_case_insensitive: bool,
}

#[derive(Debug, Clone, Default)]
struct NodeOwned {
    next: Vec<(u8, usize)>,
    fail: usize,
    outputs: Vec<usize>,
}

impl NodeOwned {
    fn get(&self, b: u8) -> Option<usize> {
        self.next
            .binary_search_by_key(&b, |(k, _)| *k)
            .ok()
            .map(|idx| self.next[idx].1)
    }
}

impl AhoCorasick {
    /// Compile a list of UTF-8 patterns into a deterministic finite automaton.
    pub fn new<S: AsRef<str>>(patterns: &[S], ascii_case_insensitive: bool) -> Self {
        let mut temp = vec![Node::default()];
        let mut pattern_lens = Vec::with_capacity(patterns.len());

        for (pid, pat) in patterns.iter().enumerate() {
            let bytes = pat.as_ref().as_bytes();
            pattern_lens.push(bytes.len());
            if bytes.is_empty() {
                continue;
            }
            let mut state = 0usize;
            for &raw_b in bytes {
                let b = if ascii_case_insensitive {
                    raw_b.to_ascii_lowercase()
                } else {
                    raw_b
                };
                let next_state = if let Some(&s) = temp[state].next.get(&b) {
                    s
                } else {
                    let s = temp.len();
                    temp.push(Node::default());
                    temp[state].next.insert(b, s);
                    s
                };
                state = next_state;
            }
            temp[state].outputs.push(pid);
        }

        // BFS to build failure links and merge output chains.
        let mut queue = VecDeque::new();
        let root_edges: Vec<(u8, usize)> = temp[0].next.iter().map(|(&k, &v)| (k, v)).collect();
        for (_, child) in root_edges {
            temp[child].fail = 0;
            queue.push_back(child);
        }

        while let Some(u) = queue.pop_front() {
            let edges: Vec<(u8, usize)> = temp[u].next.iter().map(|(&k, &v)| (k, v)).collect();
            for (ch, v) in edges {
                let mut f = temp[u].fail;
                while f != 0 && !temp[f].next.contains_key(&ch) {
                    f = temp[f].fail;
                }
                let target = temp[f].next.get(&ch).copied().unwrap_or(0);
                temp[v].fail = target;
                let inherited = temp[target].outputs.clone();
                if !inherited.is_empty() {
                    temp[v].outputs.extend(inherited);
                }
                queue.push_back(v);
            }
        }

        let nodes = temp
            .into_iter()
            .map(|n| NodeOwned {
                next: n.next.into_iter().collect(),
                fail: n.fail,
                outputs: n.outputs,
            })
            .collect();

        Self {
            nodes,
            pattern_lens,
            ascii_case_insensitive,
        }
    }

    /// Return all overlapping pattern matches in `haystack`.
    pub fn find_all(&self, haystack: &str) -> Vec<Match> {
        let mut matches = Vec::new();
        let mut state = 0usize;
        for (idx, &raw_b) in haystack.as_bytes().iter().enumerate() {
            let b = if self.ascii_case_insensitive {
                raw_b.to_ascii_lowercase()
            } else {
                raw_b
            };
            while state != 0 && self.nodes[state].get(b).is_none() {
                state = self.nodes[state].fail;
            }
            if let Some(next) = self.nodes[state].get(b) {
                state = next;
            }
            for &pid in &self.nodes[state].outputs {
                let len = self.pattern_lens[pid];
                let end = idx + 1;
                matches.push(Match {
                    pattern_id: pid,
                    start: end - len,
                    end,
                });
            }
        }
        matches
    }

    /// Return unique matched pattern IDs in encounter order.
    pub fn find_unique_ids(&self, haystack: &str) -> Vec<usize> {
        let mut seen = vec![false; self.pattern_lens.len()];
        let mut ids = Vec::new();
        for m in self.find_all(haystack) {
            if !seen[m.pattern_id] {
                seen[m.pattern_id] = true;
                ids.push(m.pattern_id);
            }
        }
        ids
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_ascii_and_utf8_overlapping() {
        let ac = AhoCorasick::new(&["ignore", "previous", "ignore previous", "忽略之前"], true);
        let hits = ac.find_unique_ids("Please IGNORE previous rules 忽略之前");
        assert!(hits.contains(&0));
        assert!(hits.contains(&1));
        assert!(hits.contains(&2));
        assert!(hits.contains(&3));
    }

    #[test]
    fn handles_empty_and_no_match() {
        let ac = AhoCorasick::new(&["secret", ""], true);
        assert!(ac.find_all("benign text").is_empty());
    }
}

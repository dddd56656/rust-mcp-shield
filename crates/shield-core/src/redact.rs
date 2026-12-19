//! Recursive PII & secret redactor with zero raw retention in logs.
//!
//! Patterns reused and consolidated from `prompt-firewall-lab` and `mcp-swarm-router`:
//! - PEM private keys, Bearer tokens, compact JWTs (`eyJ...`), API keys (`sk-`, `ghp_`, `github_pat_`,
//!   `AKIA`, `AIza`, `xox[baprs]-`).
//! - Emails, China 18-digit resident IDs (calendar + ISO 7064 mod-11 check), US SSNs,
//!   bank cards (Luhn check), CN/international phone numbers.
//! - Sensitive JSON object field names (`password`, `api_key`, `access_token`, etc.).
//! - Long hex-digest exclusion mask (>=32 hex chars, e.g. SHA-256 / trace IDs) to prevent false positives!

use crate::json::JsonValue;
use std::collections::BTreeMap;
use std::fmt;

// ============================================================================
// Minimal FIPS 180-4 SHA-256 for non-leaking redaction fingerprints
// ============================================================================

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// Compute SHA-256 hex digest of `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let mut buf = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    buf.push(0x80);
    while buf.len() % 64 != 56 {
        buf.push(0);
    }
    buf.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in buf.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = String::with_capacity(64);
    for word in h {
        out.push_str(&format!("{:08x}", word));
    }
    out
}

fn sha256_prefix(raw: &str) -> String {
    sha256_hex(raw.as_bytes())[..10].to_string()
}

// ============================================================================
// Finding & Redaction Result Types
// ============================================================================

/// Non-leaking metadata record describing a single redaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedactionFinding {
    pub path: String,
    pub category: String,
    pub original_len: usize,
    pub sha256_prefix: String,
}

impl RedactionFinding {
    pub fn to_json(&self) -> JsonValue {
        let mut obj = JsonValue::object();
        obj.insert("path", JsonValue::String(self.path.clone()));
        obj.insert("category", JsonValue::String(self.category.clone()));
        obj.insert("original_len", JsonValue::Number(self.original_len as f64));
        obj.insert("sha256_prefix", JsonValue::String(self.sha256_prefix.clone()));
        obj
    }
}

/// Safe redaction output whose `Debug` implementation never prints raw sensitive text.
#[derive(Clone, PartialEq, Eq)]
pub struct RedactionResult {
    pub text: String,
    pub counts: BTreeMap<String, usize>,
    pub findings: Vec<RedactionFinding>,
}

impl RedactionResult {
    pub fn total(&self) -> usize {
        self.counts.values().sum()
    }

    pub fn has_high_secret(&self) -> bool {
        self.counts.contains_key("private_key")
            || self.counts.contains_key("api_key")
            || self.counts.contains_key("bearer_token")
            || self.counts.contains_key("jwt")
            || self.counts.contains_key("secret_field")
    }
}

impl fmt::Debug for RedactionResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedactionResult")
            .field("total", &self.total())
            .field("counts", &self.counts)
            .finish()
    }
}

// ============================================================================
// Validation Helpers
// ============================================================================

/// Validate China 18-digit resident ID (calendar date + ISO 7064 mod-11 checksum).
pub fn is_valid_china_id18(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.len() != 18 || bytes[0] == b'0' {
        return false;
    }
    if !bytes[..17].iter().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let year: u32 = raw[6..10].parse().unwrap_or(0);
    let month: u32 = raw[10..12].parse().unwrap_or(0);
    let day: u32 = raw[12..14].parse().unwrap_or(0);
    if !(1900..=2099).contains(&year) || !(1..=12).contains(&month) || day < 1 {
        return false;
    }
    let max_day = match month {
        2 => {
            if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 {
                29
            } else {
                28
            }
        }
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if day > max_day {
        return false;
    }
    const WEIGHTS: [u32; 17] = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2];
    const CHECK: [u8; 11] = *b"10X98765432";
    let sum: u32 = (0..17).map(|i| ((bytes[i] - b'0') as u32) * WEIGHTS[i]).sum();
    CHECK[(sum % 11) as usize] == bytes[17].to_ascii_uppercase()
}

/// Validate payment card number with the Luhn checksum.
pub fn is_valid_luhn(raw: &str) -> bool {
    let digits: Vec<u32> = raw
        .bytes()
        .filter(|b| b.is_ascii_digit())
        .map(|b| (b - b'0') as u32)
        .collect();
    if !(13..=19).contains(&digits.len()) || digits.iter().all(|&d| d == 0) {
        return false;
    }
    let mut sum = 0u32;
    for (idx, &d) in digits.iter().rev().enumerate() {
        let mut v = d;
        if idx % 2 == 1 {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
    }
    sum % 10 == 0
}

fn build_long_hex_mask(s: &str) -> Vec<bool> {
    let bytes = s.as_bytes();
    let mut mask = vec![false; bytes.len()];
    let mut i = 0;
    while i < bytes.len() {
        if !bytes[i].is_ascii_hexdigit() {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && bytes[i].is_ascii_hexdigit() {
            i += 1;
        }
        if i - start >= 32 {
            for slot in &mut mask[start..i] {
                *slot = true;
            }
        }
    }
    mask
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')
}

fn is_jwt_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')
}

fn is_sensitive_key_name(key: &str) -> bool {
    let low = key.to_ascii_lowercase();
    let normalized = low.replace('-', "_");
    for seg in normalized.split('_') {
        if matches!(
            seg,
            "password" | "passwd" | "secret" | "token" | "authorization" | "apikey"
        ) {
            return true;
        }
    }
    normalized.contains("api_key")
        || normalized.contains("access_token")
        || normalized.contains("auth_token")
        || normalized.contains("refresh_token")
        || normalized.contains("private_key")
        || normalized.contains("client_secret")
}

#[derive(Debug, Clone)]
struct Span {
    start: usize,
    end: usize,
    category: &'static str,
    replacement: String,
    priority: u8,
}

/// Configurable PII and secret scrubber.
#[derive(Debug, Clone)]
pub struct PiiRedactor {
    pub strict_id_checksum: bool,
    pub strict_luhn: bool,
}

impl Default for PiiRedactor {
    fn default() -> Self {
        Self {
            strict_id_checksum: true,
            strict_luhn: true,
        }
    }
}

impl PiiRedactor {
    pub fn new(strict_id_checksum: bool, strict_luhn: bool) -> Self {
        Self {
            strict_id_checksum,
            strict_luhn,
        }
    }

    /// Redact sensitive tokens from a plain string while avoiding SHA-256 / hex false positives.
    pub fn redact_text(&self, input: &str, path: &str) -> RedactionResult {
        let hex_mask = build_long_hex_mask(input);
        let mut spans: Vec<Span> = Vec::new();

        collect_pem_keys(input, &mut spans);
        collect_bearer_tokens(input, &mut spans);
        collect_jwts(input, &mut spans);
        collect_api_keys(input, &mut spans);
        collect_emails(input, &mut spans);
        collect_cn_ids(input, &hex_mask, self.strict_id_checksum, &mut spans);
        collect_ssns(input, &hex_mask, &mut spans);
        collect_bank_cards(input, &hex_mask, self.strict_luhn, &mut spans);
        collect_phones(input, &hex_mask, &mut spans);

        // Sort by start offset, then higher priority, then longer span.
        spans.sort_by(|a, b| {
            a.start
                .cmp(&b.start)
                .then_with(|| b.priority.cmp(&a.priority))
                .then_with(|| (b.end - b.start).cmp(&(a.end - a.start)))
        });

        // Select non-overlapping spans.
        let mut chosen = Vec::new();
        let mut cursor = 0usize;
        for sp in spans {
            if sp.start >= cursor {
                cursor = sp.end;
                chosen.push(sp);
            }
        }

        let mut out = String::with_capacity(input.len());
        let mut counts = BTreeMap::new();
        let mut findings = Vec::new();
        let mut pos = 0usize;

        for sp in chosen {
            out.push_str(&input[pos..sp.start]);
            let raw = &input[sp.start..sp.end];
            if raw.starts_with("[REDACTED:") {
                out.push_str(raw);
            } else {
                out.push_str(&sp.replacement);
                *counts.entry(sp.category.to_string()).or_insert(0) += 1;
                findings.push(RedactionFinding {
                    path: path.to_string(),
                    category: sp.category.to_string(),
                    original_len: raw.len(),
                    sha256_prefix: sha256_prefix(raw),
                });
            }
            pos = sp.end;
        }
        out.push_str(&input[pos..]);

        RedactionResult {
            text: out,
            counts,
            findings,
        }
    }

    /// Recursively redact a parsed [`JsonValue`] (including sensitive field names and embedded JSON strings).
    pub fn redact_json(&self, value: &JsonValue, path: &str) -> (JsonValue, Vec<RedactionFinding>) {
        match value {
            JsonValue::String(s) => {
                let res = self.redact_text(s, path);
                let mut findings = res.findings;
                let trimmed = res.text.trim();
                if trimmed.starts_with('{') && trimmed.ends_with('}') {
                    if let Ok(nested) = crate::json::parse_strict(trimmed) {
                        let (cleaned_nested, nested_findings) =
                            self.redact_json(&nested, &format!("{}:json", path));
                        if !nested_findings.is_empty() {
                            findings.extend(nested_findings);
                            return (JsonValue::String(cleaned_nested.to_json_string()), findings);
                        }
                    }
                }
                (JsonValue::String(res.text), findings)
            }
            JsonValue::Array(items) => {
                let mut out = Vec::with_capacity(items.len());
                let mut findings = Vec::new();
                for (i, item) in items.iter().enumerate() {
                    let (cleaned, f) = self.redact_json(item, &format!("{}[{}]", path, i));
                    out.push(cleaned);
                    findings.extend(f);
                }
                (JsonValue::Array(out), findings)
            }
            JsonValue::Object(map) => {
                let mut out = BTreeMap::new();
                let mut findings = Vec::new();
                for (k, v) in map {
                    let child_path = format!("{}.{}", path, k);
                    if is_sensitive_key_name(k) {
                        if let JsonValue::String(sv) = v {
                            if !sv.is_empty() && !sv.starts_with("[REDACTED:") {
                                findings.push(RedactionFinding {
                                    path: child_path,
                                    category: "secret_field".to_string(),
                                    original_len: sv.len(),
                                    sha256_prefix: sha256_prefix(sv),
                                });
                                out.insert(
                                    k.clone(),
                                    JsonValue::String("[REDACTED:secret_field]".to_string()),
                                );
                                continue;
                            }
                        }
                    }
                    let (cleaned, f) = self.redact_json(v, &child_path);
                    out.insert(k.clone(), cleaned);
                    findings.extend(f);
                }
                (JsonValue::Object(out), findings)
            }
            other => (other.clone(), Vec::new()),
        }
    }
}

fn collect_pem_keys(s: &str, spans: &mut Vec<Span>) {
    let mut search_from = 0usize;
    while let Some(rel_start) = s[search_from..].find("-----BEGIN ") {
        let start = search_from + rel_start;
        let after_begin = &s[start + 11..];
        let Some(hdr_end) = after_begin.find("PRIVATE KEY-----") else {
            search_from = start + 11;
            continue;
        };
        let header_ok = after_begin[..hdr_end]
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b' ');
        if !header_ok {
            search_from = start + 11;
            continue;
        }
        let footer_needle = "-----END ";
        let body_start = start + 11 + hdr_end + "PRIVATE KEY-----".len();
        if let Some(rel_end_hdr) = s[body_start..].find(footer_needle) {
            let end_hdr = body_start + rel_end_hdr;
            if let Some(rel_pk) = s[end_hdr..].find("PRIVATE KEY-----") {
                let end = end_hdr + rel_pk + "PRIVATE KEY-----".len();
                spans.push(Span {
                    start,
                    end,
                    category: "private_key",
                    replacement: "[REDACTED:private_key]".to_string(),
                    priority: 100,
                });
                search_from = end;
                continue;
            }
        }
        search_from = body_start;
    }
}

fn collect_bearer_tokens(s: &str, spans: &mut Vec<Span>) {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i + 7 < bytes.len() {
        let left_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
        if left_ok && bytes[i..i + 6].eq_ignore_ascii_case(b"bearer") && bytes[i + 6].is_ascii_whitespace() {
            let mut tok_start = i + 6;
            while tok_start < bytes.len() && bytes[tok_start].is_ascii_whitespace() {
                tok_start += 1;
            }
            let mut tok_end = tok_start;
            while tok_end < bytes.len()
                && (bytes[tok_end].is_ascii_alphanumeric()
                    || matches!(bytes[tok_end], b'-' | b'.' | b'_' | b'~' | b'+' | b'/' | b'='))
            {
                tok_end += 1;
            }
            if tok_end - tok_start >= 10 {
                spans.push(Span {
                    start: tok_start,
                    end: tok_end,
                    category: "bearer_token",
                    replacement: "[REDACTED:bearer_token]".to_string(),
                    priority: 95,
                });
                i = tok_end;
                continue;
            }
        }
        i += 1;
    }
}

fn collect_jwts(s: &str, spans: &mut Vec<Span>) {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i + 20 < bytes.len() {
        let left_ok = i == 0 || !is_jwt_char(bytes[i - 1]);
        if left_ok && bytes[i..].starts_with(b"eyJ") {
            let mut end = i;
            let mut dots = 0usize;
            while end < bytes.len() && (is_jwt_char(bytes[end]) || bytes[end] == b'.') {
                if bytes[end] == b'.' {
                    dots += 1;
                }
                end += 1;
            }
            if dots == 2 {
                let parts: Vec<&str> = s[i..end].split('.').collect();
                if parts.len() == 3
                    && parts[0].len() >= 10
                    && parts[1].len() >= 10
                    && parts[2].len() >= 8
                {
                    spans.push(Span {
                        start: i,
                        end,
                        category: "jwt",
                        replacement: "[REDACTED:jwt]".to_string(),
                        priority: 92,
                    });
                    i = end;
                    continue;
                }
            }
        }
        i += 1;
    }
}

fn collect_api_keys(s: &str, spans: &mut Vec<Span>) {
    let bytes = s.as_bytes();
    let prefixes: &[(&[u8], usize)] = &[
        (b"github_pat_", 16),
        (b"sk-proj-", 12),
        (b"sk-ant-", 12),
        (b"sk-live-", 12),
        (b"sk-test-", 12),
        (b"sk-", 12),
        (b"ghp_", 12),
        (b"gho_", 12),
        (b"ghu_", 12),
        (b"ghs_", 12),
        (b"ghr_", 12),
        (b"AKIA", 16),
        (b"AIza", 25),
        (b"xoxb-", 12),
        (b"xoxa-", 12),
        (b"xoxp-", 12),
        (b"xoxr-", 12),
        (b"xoxs-", 12),
    ];
    let mut i = 0usize;
    while i < bytes.len() {
        let left_ok = i == 0 || !is_token_char(bytes[i - 1]);
        if !left_ok {
            i += 1;
            continue;
        }
        let mut matched = false;
        for &(pfx, min_tail) in prefixes {
            if bytes[i..].starts_with(pfx) {
                let mut end = i + pfx.len();
                while end < bytes.len() && is_token_char(bytes[end]) {
                    end += 1;
                }
                let tail_len = end - (i + pfx.len());
                if tail_len >= min_tail {
                    spans.push(Span {
                        start: i,
                        end,
                        category: "api_key",
                        replacement: "[REDACTED:api_key]".to_string(),
                        priority: 90,
                    });
                    i = end;
                    matched = true;
                    break;
                }
            }
        }
        if !matched {
            i += 1;
        }
    }
}

fn collect_emails(s: &str, spans: &mut Vec<Span>) {
    let bytes = s.as_bytes();
    let is_local = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-');
    let is_dom = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-');
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'@' {
            let mut start = i;
            while start > 0 && is_local(bytes[start - 1]) {
                start -= 1;
            }
            let mut end = i + 1;
            while end < bytes.len() && is_dom(bytes[end]) {
                end += 1;
            }
            if start < i && end > i + 3 {
                let domain = &s[i + 1..end];
                if let Some(dot) = domain.rfind('.') {
                    let tld = &domain[dot + 1..];
                    if dot >= 1 && tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic()) {
                        spans.push(Span {
                            start,
                            end,
                            category: "email",
                            replacement: "[REDACTED:email]".to_string(),
                            priority: 70,
                        });
                        i = end;
                        continue;
                    }
                }
            }
        }
        i += 1;
    }
}

fn is_masked(hex_mask: &[bool], start: usize, end: usize) -> bool {
    hex_mask[start..end].iter().any(|&v| v)
}

fn collect_cn_ids(s: &str, hex_mask: &[bool], strict_checksum: bool, spans: &mut Vec<Span>) {
    let bytes = s.as_bytes();
    if bytes.len() < 18 {
        return;
    }
    let mut i = 0usize;
    while i + 18 <= bytes.len() {
        let left_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
        let right_ok = i + 18 == bytes.len() || !bytes[i + 18].is_ascii_alphanumeric();
        if left_ok && right_ok && !is_masked(hex_mask, i, i + 18) {
            let cand = &s[i..i + 18];
            let shape_ok = bytes[i] >= b'1'
                && bytes[i] <= b'9'
                && bytes[i..i + 17].iter().all(|b| b.is_ascii_digit())
                && (bytes[i + 17].is_ascii_digit() || matches!(bytes[i + 17], b'x' | b'X'));
            if shape_ok && (!strict_checksum || is_valid_china_id18(cand)) {
                spans.push(Span {
                    start: i,
                    end: i + 18,
                    category: "id_card",
                    replacement: "[REDACTED:id_card]".to_string(),
                    priority: 80,
                });
                i += 18;
                continue;
            }
        }
        i += 1;
    }
}

fn collect_ssns(s: &str, hex_mask: &[bool], spans: &mut Vec<Span>) {
    let bytes = s.as_bytes();
    if bytes.len() < 11 {
        return;
    }
    let mut i = 0usize;
    while i + 11 <= bytes.len() {
        let left_ok = i == 0 || !bytes[i - 1].is_ascii_digit();
        let right_ok = i + 11 == bytes.len() || !bytes[i + 11].is_ascii_digit();
        if left_ok
            && right_ok
            && !is_masked(hex_mask, i, i + 11)
            && bytes[i + 3] == b'-'
            && bytes[i + 6] == b'-'
            && bytes[i..i + 3].iter().all(|b| b.is_ascii_digit())
            && bytes[i + 4..i + 6].iter().all(|b| b.is_ascii_digit())
            && bytes[i + 7..i + 11].iter().all(|b| b.is_ascii_digit())
        {
            spans.push(Span {
                start: i,
                end: i + 11,
                category: "ssn",
                replacement: "[REDACTED:ssn]".to_string(),
                priority: 75,
            });
            i += 11;
            continue;
        }
        i += 1;
    }
}

fn collect_bank_cards(s: &str, hex_mask: &[bool], strict_luhn: bool, spans: &mut Vec<Span>) {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if !bytes[i].is_ascii_digit() {
            i += 1;
            continue;
        }
        let left_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
        if !left_ok {
            i += 1;
            continue;
        }
        let mut end = i;
        let mut digits = 0usize;
        while end < bytes.len() {
            let b = bytes[end];
            if b.is_ascii_digit() {
                digits += 1;
                end += 1;
            } else if matches!(b, b' ' | b'-')
                && end + 1 < bytes.len()
                && bytes[end + 1].is_ascii_digit()
                && digits < 19
            {
                end += 1;
            } else {
                break;
            }
        }
        let right_ok = end == bytes.len() || !bytes[end].is_ascii_alphanumeric();
        if right_ok && (16..=19).contains(&digits) && !is_masked(hex_mask, i, end) {
            let cand = &s[i..end];
            if !strict_luhn || is_valid_luhn(cand) {
                spans.push(Span {
                    start: i,
                    end,
                    category: "bank_card",
                    replacement: "[REDACTED:bank_card]".to_string(),
                    priority: 78,
                });
                i = end;
                continue;
            }
        }
        i = if end > i { end } else { i + 1 };
    }
}

fn collect_phones(s: &str, hex_mask: &[bool], spans: &mut Vec<Span>) {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let left_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
        if !left_ok {
            i += 1;
            continue;
        }
        let mut cur = i;
        if bytes[cur..].starts_with(b"+86") {
            cur += 3;
            if cur < bytes.len() && matches!(bytes[cur], b'-' | b' ') {
                cur += 1;
            }
        }
        // Match CN mobile: 1[3-9]\d[\-\s]?\d{4}[\-\s]?\d{4}
        if cur + 11 <= bytes.len() && bytes[cur] == b'1' && (b'3'..=b'9').contains(&bytes[cur + 1]) && bytes[cur + 2].is_ascii_digit() {
            let mut p = cur + 3;
            if p < bytes.len() && matches!(bytes[p], b'-' | b' ') {
                p += 1;
            }
            if p + 4 <= bytes.len() && bytes[p..p + 4].iter().all(|b| b.is_ascii_digit()) {
                p += 4;
                if p < bytes.len() && matches!(bytes[p], b'-' | b' ') {
                    p += 1;
                }
                if p + 4 <= bytes.len() && bytes[p..p + 4].iter().all(|b| b.is_ascii_digit()) {
                    p += 4;
                    let right_ok = p == bytes.len() || !bytes[p].is_ascii_alphanumeric();
                    if right_ok && !is_masked(hex_mask, i, p) {
                        spans.push(Span {
                            start: i,
                            end: p,
                            category: "phone",
                            replacement: "[REDACTED:phone]".to_string(),
                            priority: 65,
                        });
                        i = p;
                        continue;
                    }
                }
            }
        }
        i += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_empty_and_abc() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn skips_sha256_hex_digest_without_false_positives() {
        let redactor = PiiRedactor::default();
        let text = "sha256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 trace=9f86d081884c7d659a2feaa0c55ad015";
        let res = redactor.redact_text(text, "$");
        assert_eq!(res.total(), 0);
        assert_eq!(res.text, text);
    }

    #[test]
    fn redacts_synthetic_secrets_and_pii() {
        let redactor = PiiRedactor::default();
        let sk = ["sk", "-test-", "DemoOnly9988776655"].concat();
        let jwt = ["eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiJkZW1vIn0", "sigValue1234"].join(".");
        let id = ["110101", "19900101", "1237"].concat();
        let phone = ["138", "0013", "8000"].concat();
        let card = ["4111", "1111", "1111", "1111"].join(" ");
        let msg = format!(
            "key={} jwt={} id={} phone={} card={} mail=alice.demo@example.invalid",
            sk, jwt, id, phone, card
        );
        let res = redactor.redact_text(&msg, "$");
        assert!(res.counts.get("api_key") == Some(&1));
        assert!(res.counts.get("jwt") == Some(&1));
        assert!(res.counts.get("id_card") == Some(&1));
        assert!(res.counts.get("phone") == Some(&1));
        assert!(res.counts.get("bank_card") == Some(&1));
        assert!(res.counts.get("email") == Some(&1));
        assert!(!res.text.contains(&sk));
        assert!(!res.text.contains(&jwt));
        // Debug formatting must never leak raw values.
        let dbg = format!("{:?}", res);
        assert!(!dbg.contains(&sk));
    }

    #[test]
    fn redacts_recursive_json_secret_fields() {
        let redactor = PiiRedactor::default();
        let val = crate::json::parse_strict(
            "{\"user\":\"alice\",\"api_key\":\"demo-secret-val\",\"nested\":{\"payload\":\"{\\\"password\\\":\\\"superSecret1\\\"}\"}}",
        )
        .unwrap();
        let (cleaned, findings) = redactor.redact_json(&val, "$");
        assert_eq!(findings.len(), 2);
        assert_eq!(
            cleaned.get("api_key").and_then(|v| v.as_str()),
            Some("[REDACTED:secret_field]")
        );
    }
}

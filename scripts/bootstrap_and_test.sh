#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

INCLUDE_GATEWAY="${1:-0}"

echo "==> Validating data/mcp_attack_corpus.json"
python3 -c 'import json; d=json.load(open("data/mcp_attack_corpus.json", encoding="utf-8")); assert len(d["samples"])>=40; print("Corpus OK:", d["stats"])'

echo "==> Checking and testing zero-dependency core & CLI (--offline)"
cargo check --workspace --all-targets --offline
cargo test --workspace --offline

echo "==> Running CLI benchmark"
cargo run --release -p shield-cli --offline -- bench --profile all

if [ "$INCLUDE_GATEWAY" = "--with-gateway" ] || [ "$INCLUDE_GATEWAY" = "1" ]; then
    echo "==> Checking optional shield-gateway (requires online cargo fetch)"
    cargo check --manifest-path crates/shield-gateway/Cargo.toml --features http-proxy
fi

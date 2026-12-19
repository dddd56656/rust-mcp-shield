param(
    [switch]$IncludeGateway,
    [switch]$Docker
)

$ErrorActionPreference = "Stop"
$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
Set-Location $RepoRoot

Write-Host "==> Checking data/mcp_attack_corpus.json"
python -c "import json; d=json.load(open('data/mcp_attack_corpus.json', encoding='utf-8')); assert len(d['samples'])>=40; print('Corpus OK:', d['stats'])"

if ($Docker) {
    Write-Host "==> Building and running test stage in Docker (rust:1.85-slim)"
    docker build --target builder -t rust-mcp-shield:builder .
    docker build -t rust-mcp-shield:latest .
    docker run --rm rust-mcp-shield:latest bench
    exit $LASTEXITCODE
}

Write-Host "==> Running offline cargo check (all targets: lib, bin, tests)"
cargo check --offline --all-targets --manifest-path crates/shield-core/Cargo.toml
cargo check --offline --all-targets --manifest-path crates/shield-cli/Cargo.toml

if (Get-Command link.exe -ErrorAction SilentlyContinue) {
    Write-Host "==> MSVC linker detected; running cargo test --workspace --offline"
    cargo test --workspace --offline
} else {
    Write-Warning "MSVC link.exe not found on PATH. Skipped linking/running cargo test locally; use Docker (-Docker) or Linux/MSVC Build Tools."
}

if ($IncludeGateway) {
    Write-Host "==> Checking optional shield-gateway (requires online cargo fetch)"
    cargo check --manifest-path crates/shield-gateway/Cargo.toml --features http-proxy
}

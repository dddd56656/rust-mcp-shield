# HANDOFF — rust-mcp-shield

面向人类维护者与后续 AI Agent 的交接清单。

## 1. 当前验证状态（诚实记录）

所在主机：`rustc 1.93.0` / `cargo 1.93.0`（`x86_64-pc-windows-msvc`），**未安装 MSVC `link.exe`**，且本地 Docker 未缓存 `rust:1.85-slim` 镜像（仅缓存了 `debian:12-slim` 等基础镜像）。

- **已验证通过（本地执行）**：
  - `cargo check --offline --manifest-path crates/shield-core/Cargo.toml`（详见最新执行结果）
  - `cargo check --offline --manifest-path crates/shield-cli/Cargo.toml`
  - `cargo check --offline --all-targets --manifest-path crates/shield-core/Cargo.toml`（含单测与 `tests/integration.rs` 类型/借用检查）
  - `cargo check --offline --all-targets --manifest-path crates/shield-cli/Cargo.toml`（含 CLI 单测类型/借用检查）
  - `cargo check --workspace --offline`
  - `data/mcp_attack_corpus.json` 已通过 Python 生成并校验（共 95 条双语合成样本：59 攻击 + 36 良性对照）。
- **未在本地执行（需要 Linux Rust / Docker `rust:1.85-slim` / MSVC `link.exe` / 在线 `cargo fetch`）**：
  - 未运行 `cargo test --workspace --offline`（因缺少 `link.exe` 无法生成测试可执行文件）。
  - 未运行 `cargo clippy` / `cargo fmt`（本地未安装对应 rustup 组件）。
  - 未运行 `cargo run -p shield-cli -- bench` 或 `demo`。
  - 未编译 `crates/shield-gateway`（`axum 0.8.9`、`tower 0.5.3`、`aho-corasick 1.1.5`、`rmcp 3.12.1`、`tokio`、`serde`、`serde_json` 均需线上 `cargo fetch`）。
- **Git 提交状态**：按要求**未执行任何 commit**，工作区保留未提交改动待统一复核。

## 2. 文件地图

- `Cargo.toml`：根工作区（`members = ["crates/shield-core", "crates/shield-cli"]`，`exclude = ["crates/shield-gateway"]`，`default-members` 同离线成员，避免 `cargo check --offline` 因 crates.io 依赖失败）。
- `crates/shield-core/src/`：
  - `lib.rs`：`#![forbid(unsafe_code)]`，`ShieldPipeline` / `ScanRequest` / `ShieldDecision`。
  - `json.rs`：严格 RFC 8259 JSON 解析与规范化序列化（BOM 安全、拒重键、拒尾随、限字节与深度、UTF-16 代理对）。
  - `protocol.rs`：JSON-RPC 2.0 / MCP 帧校验与递归工具描述 / `inputSchema` 投毒审计。
  - `normalizer.rs`：零宽/Bidi 剥离、NFKC-lite、混合脚本同形字折叠（保护独立希腊数学符号）、Base64 严格解码、递归 URL 解码、leetspeak 视图。
  - `automaton.rs`：纯 Rust 字节级 Aho-Corasick 多模式自动机。
  - `stage1.rs`：Stage-I 语法扫描器（含多轮升级、混淆确认放大、金丝雀检测、教育语境降权）。
  - `stage2.rs`：Stage-II 语义漂移评分器（`EmbeddingProvider` trait + 本地词元/3-gram 余弦/Jaccard 回退）。
  - `ddg.rs`：`MindGuard` 风格 Decision Dependence Graph（环安全 BFS 污点追踪、特权调用/外传链阻断）。
  - `stage3.rs`：Stage-III 策略仲裁与 glob RBAC（`deny` 优先 + 可插拔 `ArbiterHook`）。
  - `redact.rs`：内嵌纯 Rust FIPS 180-4 SHA-256 指纹 + 递归 PII/密钥脱敏（32+ 位十六进制摘要防误报、mod-11 身份证、Luhn 银行卡、JWT）。
  - `corpus.rs` / `bench.rs`：内嵌语料加载与三档 profile 评估（Recall/ASR/FPR/Precision/F1、p50/p95/p99）。
- `crates/shield-core/tests/integration.rs`：端到端集成测试套件。
- `crates/shield-cli/src/main.rs`：6 子命令 CLI 与 BOM 安全 stdio MCP 服务端。
- `crates/shield-gateway/`：独立可选 HTTP+MCP 反向代理骨架（`http-proxy` / `rmcp-server` features）。
- `data/mcp_attack_corpus.json`：95 条双语合成语料（来源见 `docs/UPSTREAM_AND_PAPERS.md`）。
- `Dockerfile`、`.github/workflows/ci.yml`、`scripts/bootstrap_and_test.{ps1,sh}`、`LICENSE`、`.gitignore`。
- `README.md`、`docs/UPSTREAM_AND_PAPERS.md`、`HANDOFF.md`。

## 3. 下一步建议（在 Linux / Docker / MSVC 主机执行）

1. 运行完整离线测试与基准：
   ```bash
   cargo test --workspace --offline
   cargo run --release -p shield-cli --offline -- bench --profile all
   ```
   重点核对 `corpus_loads_and_layered_beats_naive_baseline` 断言；如个别 `layered_default` 对 `hard_ood` 或良性近似样本的阈值需微调，可在 `stage1.rs` / `stage3.rs` 调整并记录实测 TP/FN/FP/TN。
2. 运行静态检查与格式：
   ```bash
   cargo fmt --all --check
   cargo clippy --workspace --all-targets --offline -- -D warnings
   ```
3. 在线环境验证 `shield-gateway`：
   ```bash
   cargo check --manifest-path crates/shield-gateway/Cargo.toml --features http-proxy
   cargo check --manifest-path crates/shield-gateway/Cargo.toml --features rmcp-server
   ```
   并基于实际拉取的 `rmcp = "3.12.1"` 文档补全 `rmcp_adapter` 中的 `ServerHandler` 实现与上游 HTTP MCP 转发逻辑。
4. 可选：构建并运行容器 smoke test：
   ```bash
   docker build -t rust-mcp-shield:latest .
   docker run --rm rust-mcp-shield:latest demo
   ```

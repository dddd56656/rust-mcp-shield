# 上游论文、安全建议与开源依赖映射

本文件仅记录经核实的引用编号与仓库来源，不添加未经验证的 URL 或 ID。

## 学术论文与安全建议

| 引用 | 标识 / 发表信息 | 本项目复用与落地位置 |
| --- | --- | --- |
| `MCP-Guard` | Wenpeng Xing et al., `arXiv:2508.10991` (ACL 2026 Findings) | 三阶段级联防御架构：`crates/shield-core/src/stage1.rs`（语法与规范化）、`stage2.rs`（语义漂移 + 可插拔 `EmbeddingProvider`）、`stage3.rs`（策略/RBAC 与可插拔 `ArbiterHook`） |
| `MindGuard` | Zhiqiang Wang et al., `arXiv:2508.20412` | Decision Dependence Graph (`DDG`) 污点溯源追踪：`crates/shield-core/src/ddg.rs`，阻断不可信工具输出 / 投毒工具描述流向特权调用或外部 Sink |
| `MCPTox` | Zhiqiang Wang et al., `arXiv:2508.14925` (AAAI 2026) | 真实 MCP 工具投毒攻击 (TPA) 威胁模型：映射到 `protocol.rs` 的递归工具描述/`inputSchema` 审计规则与 `data/mcp_attack_corpus.json` 中的 `TP-A*` 合成样本 |
| `Breaking the Protocol` | N. Maloyan & D. Namiot, `arXiv:2601.17549` | MCP 协议层提示词注入分析：映射到 `json.rs` / `protocol.rs` 的严格 JSON-RPC 2.0 帧校验（BOM 安全、拒重复键、拒尾随字节、大小与深度上限）与 schema 字段注入检测 |
| NSA MCP Security Advisory | NSA "Model Context Protocol (MCP): Security Design Considerations for AI-Driven Automation" (May 2026) | 最小权限 RBAC（拒绝优先）、外部工具不可信输入隔离、工具元数据审计与结构化脱敏审计日志原则（`stage3.rs`、`redact.rs`） |

## 开源 Crates 映射（可选 `crates/shield-gateway`）

为保持核心库可在离线 / 气隙环境零依赖通过 `cargo check --offline`，上述网络与加速 crate 统一放入已从默认工作区 `exclude` 的独立网关包 `crates/shield-gateway/Cargo.toml`：

| Crate / 仓库 | 锁定版本 | 状态 | 用途 |
| --- | --- | --- | --- |
| `modelcontextprotocol/rust-sdk` (`rmcp`) | `3.12.1` | 需线上 `cargo fetch`（feature `rmcp-server`） | 官方 Rust MCP SDK 适配边界（`crates/shield-gateway/src/lib.rs`） |
| `axum` | `0.8.9` | 需线上 `cargo fetch`（feature `http-proxy`） | 异步 HTTP 安全网关路由（`/healthz`、`/v1/scan`、`/v1/audit-tool`、`/v1/redact`、`/v1/ddg-demo`、`/v1/bench`） |
| `tower` | `0.5.3` | 需线上 `cargo fetch`（feature `http-proxy`） | 中间件组合（`ConcurrencyLimitLayer` 并发限流 + Axum body 大小限制） |
| `aho-corasick` | `1.1.5` | 需线上 `cargo fetch`（feature `http-proxy`） | 网关层 SIMD 加速多模式预过滤（核心库离线内置纯 Rust AC 自动机 `automaton.rs`） |

## 本地同源项目复用说明

| 源项目（只读参考） | 复用内容 | 本项目位置 |
| --- | --- | --- |
| `nextgen/prompt-firewall-lab` | 合成双语对抗样本与良性近似对照样本（全部惰性测试数据，不含真实凭据）、规范化管线与 PII 正则规则、`naive_keyword`/`layered_default`/`strict_zero_trust` 三档 profile | `data/mcp_attack_corpus.json`（`source: "prompt-firewall-lab"`）、`normalizer.rs`、`stage1.rs`、`redact.rs` |
| `nextgen/mcp-swarm-router` | BOM 安全 JSON-RPC 2.0 帧处理、角色级 glob RBAC（`deny` 优先）、敏感字段名递归脱敏与非泄露 `sha256_prefix` 指纹 | `protocol.rs`、`stage3.rs`、`redact.rs` |
| `aegis-edge-cpp` | ChatML 定界符伪造、双重百分号编码路径遍历、Bidi 覆盖与机器人/代码 diff 良性对照样本、SHA-256 十六进制防误报策略 | `data/mcp_attack_corpus.json`（`source: "aegis-edge-cpp"`）、`normalizer.rs`、`redact.rs` |

## 已知边界（诚实声明）

1. `shield-core` 内置的 `ShingleSemanticScorer` 是**零 GPU 本地确定性基线**（词元 + 字符 3-gram 余弦/Jaccard），不替代大型神经嵌入模型；语义改写类 `hard_ood` 样本在语料中予以保留以暴露词法/浅层语义边界。生产环境可通过 `EmbeddingProvider` 与 `ArbiterHook` trait 接入外部向量模型或 LLM 仲裁器。
2. `crates/shield-gateway` 的 `rmcp-server` feature 当前为薄适配边界（未在本地离线环境拉取 `rmcp 3.12.1` 编译），首次线上构建需对照实际 `rmcp` trait 签名完成 `ServerHandler` 绑定。
3. 语料中所有密钥/证件/银行卡/邮箱均采用合成惰性占位符（如 `example.invalid`、`DemoOnly`、校验和测试号），不包含任何真实凭据或个人数据。

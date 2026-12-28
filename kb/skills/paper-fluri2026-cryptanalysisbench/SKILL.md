---
name: paper-fluri2026-cryptanalysisbench
description: "Paper reproduction playbook for Lukas Fluri, Avital Shafran, Nicholas Carlini, Matthew Jagielski, Milad Nasr, Orr Dunkelman, Eyal Ronen, Florian Tramèr (2026, arxiv-2607-18538-cryptanalysisbench) - CryptanalysisBench:..."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, AES-GCM, CHACHA20-POLY1305, SHA256, 4-LLM-benchmark, arxiv-2607-18538-cryptanalysisbench]
---

# 论文复现指南：CryptanalysisBench: Can LLMs do Cryptanalysis?（2026）

## 1. 论文信息与边界声明
- **论文**：Lukas Fluri, Avital Shafran, Nicholas Carlini, Matthew Jagielski, Milad Nasr, Orr Dunkelman, Eyal Ronen, Florian Tramèr, *"CryptanalysisBench: Can LLMs do Cryptanalysis?"*（arXiv 2607.18538 / NeurIPS 2026 Evaluations & Datasets，2026；分类 `4-LLM-benchmark`；库内 slug `arxiv-2607-18538-cryptanalysisbench`）。
- **原始链接**：https://arxiv.org/abs/2607.18538
- **研究领域与目标原语**：大模型密码分析能力评测基准（LLM Cryptanalysis Benchmark）｜关联算法：`aes-gcm, chacha20-poly1305, sha256`。
- **严格边界**：执行平台内置形式化安全游戏自动验真套件（对应 CryptanalysisBench 自动 verifier 范式）；非 191 题完整外部评测。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `大模型密码分析能力评测基准（LLM Cryptanalysis Benchmark）`，针对 `aes-gcm, chacha20-poly1305, sha256` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：191 个真实密码分析任务，基于形式化安全游戏自动验证；前沿模型在 Tier 1 上解决 65%–86%，并在 Tier 2/缩放版本上发现实现缺陷、设计缺陷与新攻击。
- **知识库审校注记**：平台评测与安全游戏设计的主要参照；重点借鉴其“自动 verifier + 分层任务 + 记忆污染控制”。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch13.py::_repro_483_fluri2026_cryptanalysisbench`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.002s`（命令：`symagent repro-paper arxiv-2607-18538-cryptanalysisbench`）。
- **实测核心指标**：
  - `security_games_passed`: `3`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **防记忆污染与形式化安全游戏**：评估 LLM 密码分析能力时必须隔离元数据泄露、防止训练语料记忆污染，并采用可机检的加密安全游戏（如随机新鲜密钥区分/伪造游戏）打分。
- **AEAD Nonce 唯一性与 GHASH 域序**：AES-GCM 的 GHASH 采用比特反射的 $\mathrm{GF}(2^{128})$ 乘法，单次 Nonce 重用即导致认证密钥 $H$ 被二次方程求解并实现任意伪造（Forbidden Attack）。
- **ChaCha20-Poly1305 Nonce 重用与承诺边界**：标准 ChaCha20-Poly1305 在 Nonce 重用下同样完全丧失认证安全性，且原生不满足密钥承诺（Key-Committing），需 PSIV 等稳健变体补强。
- **SHA-256 压缩函数与全哈希边界**：单步/缩减步消息修改或半自由起始（SFS）碰撞/原像仅针对压缩函数内部条件，不等价于带标准 IV 与 Merkle–Damgård 长度填充的完整 SHA-256 碰撞。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper arxiv-2607-18538-cryptanalysisbench
symagent repro-paper arxiv-2607-18538-cryptanalysisbench --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch13.py`、`src/symagent/analysis/paper_repro_suite.py`

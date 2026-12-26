---
name: paper-arxiv-2407-15126-quantum-boom
description: "Paper reproduction playbook for Huiqin Xie, Li Yang (2024, arxiv-2407-15126) - Quantum Truncated Differential and Boomerang Attack"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, SKINNY, GIFT, 1.1-K, arxiv-2407-15126]
---

# 论文复现指南：Quantum Truncated Differential and Boomerang Attack（2024）

## 1. 论文信息与边界声明
- **论文**：Huiqin Xie, Li Yang, *"Quantum Truncated Differential and Boomerang Attack"*（arXiv 2407.15126，2024，库内 slug `arxiv-2407-15126`，链接 `https://arxiv.org/abs/2407.15126`）。
- **分类与目标原语**：`1.1-K`｜涉及原语：`skinny`, `gift`。
- **严格边界**：精确核验 SKINNY 与 GIFT 4-bit S 盒的 BCT 极值（16），作为量子截断差分/回旋镖分析基元。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
- **摘要与核心机制**：Facing the worldwide steady progress in building quantum computers, it is crucial for cryptographic community to design quantum-safe cryptographic primitives. To achieve this, we need to investigate the capability of cryptographic analysis tools when used by the adversaries with quantum computers. In this article, we concentrate on truncated differential and boomerang cryptanalysis. We first present a quantum algorithm which is designed for finding truncated differentials of symmetric ciphers. We prove that, with a overwhelming probability, the truncated differentials output by our algorithm must have high differential probability for the vast majority of keys in key space. Afterwards, based on this algorithm, we design a quantum algorithm which can be used to find boomerang distinguishers. The quantum circuits of both quantum algorithms contain only polynomial quantum gates. Compared to classical tools for searching truncated differentials or boomerang distinguishers, our algorithms fully utilize the strengths of quantum computing, and can maintain the polynomial complexity while fully considering the impact of S-boxes and key scheduling.

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch6.py`）运行确定性复现例程，记录全部实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper arxiv-2407-15126`，实测耗时 `0.001s`）：
  - `skinny_bct_max`: `16`
  - `gift_bct_max`: `16`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的严格边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper arxiv-2407-15126
```
- 关联文件：`src/symagent/analysis/paper_repro_batch6.py`、`src/symagent/analysis/paper_repro_suite.py`

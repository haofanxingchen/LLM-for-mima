---
name: paper-eprint-2024-1136-prob-linear
description: "Paper reproduction playbook for Zhang, Hou, Liu (2024, eprint-2024-1136) - Probabilistic Linearization: Internal Differential Collisions in up to 6 Rounds of SHA-3"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, SHA3, 1.2-I, eprint-2024-1136]
---

# 论文复现指南：Probabilistic Linearization: Internal Differential Collisions in up to 6 Rounds of SHA-3（2024）

## 1. 论文信息与边界声明
- **论文**：Zhang, Hou, Liu, *"Probabilistic Linearization: Internal Differential Collisions in up to 6 Rounds of SHA-3"*（ePrint 2024/1136，2024，库内 slug `eprint-2024-1136`，链接 `https://eprint.iacr.org/2024/1136`）。
- **分类与目标原语**：`1.2-I`｜涉及原语：`sha3`。
- **严格边界**：精确验证 Keccak 5-bit chi 层正向 deg=2 与逆向 deg=3 非对称性；非 6 轮完整碰撞。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
- **摘要与核心机制**：The SHA-3 standard consists of four cryptographic hash functions, called SHA3-224, SHA3-256, SHA3-384 and SHA3-512, and two extendable-output functions (XOFs), called SHAKE128 and SHAKE256. In this paper, we study the collision resistance of the SHA-3 instances. By analyzing the nonlinear layer, we introduce the concept of maximum difference density subspace, and develop a new target internal difference algorithm by probabilistic linearization. We also exploit new strategies for optimizing the internal differential characteristic. Further more, we figure out the expected size of collision subsets in internal differentials, by analyzing the collision probability of the digests rather than the intermediate states input to the last nonlinear layer. These techniques enhance the analysis of internal differentials, leading to the best collision attacks on four round-reduced variants of the SHA-3 instances. In particular, the number of attacked rounds is extended to 5 from 4 for SHA3-384, and to 6 from 5 for SHAKE256.

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch6.py`）运行确定性复现例程，记录全部实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper eprint-2024-1136`，实测耗时 `0.025s`）：
  - `chi_deg`: `2`
  - `chi_inv_deg`: `3`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的严格边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper eprint-2024-1136
```
- 关联文件：`src/symagent/analysis/paper_repro_batch6.py`、`src/symagent/analysis/paper_repro_suite.py`

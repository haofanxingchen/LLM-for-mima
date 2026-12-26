---
name: paper-eprint-2026-3041-sha3-internal
description: "Paper reproduction playbook for Zhongyi Zhang, Chengan Hou, Meicheng Liu (2026, eprint-2026-3041) - Internal Differential Collision Attacks against Round-Reduced SHA-3"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, SHA3, TURBOSHAKE, 1.2-I, eprint-2026-3041]
---

# 论文复现指南：Internal Differential Collision Attacks against Round-Reduced SHA-3（2026）

## 1. 论文信息与边界声明
- **论文**：Zhongyi Zhang, Chengan Hou, Meicheng Liu, *"Internal Differential Collision Attacks against Round-Reduced SHA-3"*（ePrint 2026/3041，2026，库内 slug `eprint-2026-3041`，链接 `https://eprint.iacr.org/2026/3041`）。
- **分类与目标原语**：`1.2-I`｜涉及原语：`sha3`, `turboshake`。
- **严格边界**：在 2 轮 Keccak-p[1600] 置换上实测单比特内部差分扩散权重；非降轮完整内部差分碰撞。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
- **摘要与核心机制**：改进内部差分碰撞分析，提出 conditional internal differentials、 full/probabilistic S-box linearization 与新的内部差分特征优化策略； 把 SHA3-384 碰撞从 4 轮推进到 5 轮，并首次给出 4/5/6 轮 SHAKE256 碰撞、4 轮 SHA3-512 与 6 轮 SHAKE128 的理论碰撞结果。

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch6.py`）运行确定性复现例程，记录全部实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper eprint-2026-3041`，实测耗时 `0.0s`）：
  - `keccak_2r_diff_hw`: `345`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的严格边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper eprint-2026-3041
```
- 关联文件：`src/symagent/analysis/paper_repro_batch6.py`、`src/symagent/analysis/paper_repro_suite.py`

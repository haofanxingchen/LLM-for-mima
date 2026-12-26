---
name: paper-eprint-2023-323-poseidon2
description: "Paper reproduction playbook for Lorenzo Grassi, Dmitry Khovratovich, Markus Schofnegger (2023, eprint-2023-323-poseidon2) - Poseidon2: A Faster Version of the Poseidon Hash Function"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, POSEIDON2, 1.3-H, eprint-2023-323-poseidon2]
---

# 论文复现指南：Poseidon2: A Faster Version of the Poseidon Hash Function（2023）

## 1. 论文信息与边界声明
- **论文**：Lorenzo Grassi, Dmitry Khovratovich, Markus Schofnegger, *"Poseidon2: A Faster Version of the Poseidon Hash Function"*（AFRICACRYPT 2023 / ePrint 2023/323，2023，库内 slug `eprint-2023-323-poseidon2`，链接 `https://eprint.iacr.org/2023/323`）。
- **分类与目标原语**：`1.3-H`（面向算术化（AO/ZK）密码设计）｜涉及原语：`poseidon2`。
- **严格边界**：验证 Poseidon2-Goldilocks-t4 置换单元素差分全扩散与输出规范。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. **分析方向**：分析素域幂置换（如 Goldilocks x^7）的代数次数增长速率与全扩散特性。
2. **摘要要点**：提出 Poseidon 的高速改进版本 Poseidon2，通过优化内外线性层减少最高 90% 乘法开销和 70% Plonk 约束，同时修复早期 Hades 设计的代数分析边界并同时支持 Sponge 与压缩模式。

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch3.py`）运行确定性复现例程，记录所有实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper eprint-2023-323-poseidon2`，实测耗时 `0.0s`）：
  - `goldilocks_t4_output_len`: `32`
  - `single_element_diff_full_diffusion`: `True`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的复现边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper eprint-2023-323-poseidon2
```
- 关联文件：`src/symagent/analysis/paper_repro_batch3.py`、`src/symagent/analysis/paper_repro_suite.py`

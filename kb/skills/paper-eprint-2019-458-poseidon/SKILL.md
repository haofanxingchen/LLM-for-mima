---
name: paper-eprint-2019-458-poseidon
description: "Paper reproduction playbook for Lorenzo Grassi, Dmitry Khovratovich, Christian Rechberger, Arnab Roy, Markus Schofnegger (2021, eprint-2019-458-poseidon) - Poseidon: A New Hash Function for Zero-Knowledge Proof Systems"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, POSEIDON2, 1.3-H, eprint-2019-458-poseidon]
---

# 论文复现指南：Poseidon: A New Hash Function for Zero-Knowledge Proof Systems（2021）

## 1. 论文信息与边界声明
- **论文**：Lorenzo Grassi, Dmitry Khovratovich, Christian Rechberger, Arnab Roy, Markus Schofnegger, *"Poseidon: A New Hash Function for Zero-Knowledge Proof Systems"*（USENIX Security 2021 / ePrint 2019/458，2021，库内 slug `eprint-2019-458-poseidon`，链接 `https://eprint.iacr.org/2019/458`）。
- **分类与目标原语**：`1.3-H`（面向算术化（AO/ZK）密码设计）｜涉及原语：`poseidon2`。
- **严格边界**：计算 Goldilocks 素域（2^64-2^32+1）上 x^7 S 盒代数次数达到域阶所需的最小轮数界（23 轮）。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. **分析方向**：分析素域幂置换（如 Goldilocks x^7）的代数次数增长速率与全扩散特性。
2. **摘要要点**：提出面向零知识证明系统（SNARK/STARK）的算术化友好哈希函数 Poseidon，采用 Hades 策略在大素域上混合全轮与部分轮幂次 S 盒（x^3 / x^5）和 MDS 线性层，大幅降低算术电路约束数。

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch3.py`）运行确定性复现例程，记录所有实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper eprint-2019-458-poseidon`，实测耗时 `0.0s`）：
  - `goldilocks_prime_bits`: `64`
  - `degree_growth_r1_to_r8`: `[7, 49, 343, 2401, 16807]`
  - `min_rounds_degree_ge_p`: `23`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的复现边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper eprint-2019-458-poseidon
```
- 关联文件：`src/symagent/analysis/paper_repro_batch3.py`、`src/symagent/analysis/paper_repro_suite.py`

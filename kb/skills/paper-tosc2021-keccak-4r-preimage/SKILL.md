---
name: paper-tosc2021-keccak-4r-preimage
description: "Paper reproduction playbook for Le He, Xiaoen Lin, Hongbo Yu (2021, doi-10-46586-tosc-v2021-i1-217-238) - Improved Preimage Attacks on 4-Round Keccak-224/256"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, SHA3, 1.2-J, doi-10-46586-tosc-v2021-i1-217-238]
---

# 论文复现指南：Improved Preimage Attacks on 4-Round Keccak-224/256（2021）

## 1. 论文信息与边界声明
- **论文**：Le He, Xiaoen Lin, Hongbo Yu, *"Improved Preimage Attacks on 4-Round Keccak-224/256"*（DOI 10.46586/tosc.v2021.i1.217-238，2021，库内 slug `doi-10-46586-tosc-v2021-i1-217-238`，链接 `https://doi.org/10.46586/tosc.v2021.i1.217-238`）。
- **分类与目标原语**：`1.2-J`｜涉及原语：`sha3`。
- **严格边界**：核验 FIPS 202 SHA3-224 与 SHA3-256 官方空消息向量；非 4 轮完整原像求解。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
- **摘要与核心机制**：This paper provides an improved preimage attack method on standard 4-round Keccak-224/256. The method is based on the work pioneered by Li and Sun, who design a linear structure of 2-round Keccak-224/256 with 194 degrees of freedom left. By partially linearizing 17 output bits through the last 2 rounds, they finally reach a complexity of 2207/2239 for searching a 4-round preimage. Yet under their strategy, those 17 bits are regarded as independent bits and the linearization costs a great amount of freedom. Inspired by their thoughts, we improve the partial linearization method where multiple output bits can reuse some common degrees of freedom. As a result, the complexity of preimage attack on 4-round Keccak-224/256 can be decreased to 2192/2218, which are both the best known theoretical preimage cryptanalysis so far. To support the theoretical analysis, we apply our strategy to a 64-bit partial preimage attack within practical complexity. It is remarkable that this partial linearization method can be directly applied if a better linear structure with more freedom left is proposed.

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch6.py`）运行确定性复现例程，记录全部实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper doi-10-46586-tosc-v2021-i1-217-238`，实测耗时 `0.0s`）：
  - `sha3_224_ok`: `True`
  - `sha3_256_ok`: `True`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的严格边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper doi-10-46586-tosc-v2021-i1-217-238
```
- 关联文件：`src/symagent/analysis/paper_repro_batch6.py`、`src/symagent/analysis/paper_repro_suite.py`

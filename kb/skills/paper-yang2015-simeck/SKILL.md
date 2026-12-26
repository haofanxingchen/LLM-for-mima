---
name: paper-yang2015-simeck
description: "Paper reproduction playbook for Gangqiang Yang, Bo Zhu, Valentin Suder, Mark D. Aagaard, Guang Gong (2015, yang2015simeck) - The Simeck Family of Lightweight Block Ciphers"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, SIMECK, 1.3-B, yang2015simeck]
---

# 论文复现指南：The Simeck Family of Lightweight Block Ciphers（2015）

## 1. 论文信息与边界声明
- **论文**：Gangqiang Yang, Bo Zhu, Valentin Suder, Mark D. Aagaard, Guang Gong, *"The Simeck Family of Lightweight Block Ciphers"*（CHES 2015，2015，库内 slug `yang2015simeck`，链接 `https://doi.org/10.1007/978-3-662-48324-4_16`）。
- **分类与目标原语**：`1.3-B`（对称密码标准规范与核心组件）｜涉及原语：`simeck`。
- **严格边界**：核验 CHES 2015 Table 2 全部 3 个规格（Simeck32/64、Simeck48/96、Simeck64/128）官方测试向量与 LFSR 密钥编排。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. **分析方向**：端到端核验官方标准测试向量（KAT）与加解密双向一致性，并对 S 盒与线性扩散层进行精确密码学指标审计。
2. **摘要要点**：Introduces Simeck32/64, Simeck48/96, and Simeck64/128 combining SIMON's round function structure with SPECK-style round-function reuse in key scheduling.

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch3.py`）运行确定性复现例程，记录所有实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper yang2015simeck`，实测耗时 `0.0s`）：
  - `simeck32_ct`: `770d2c76`
  - `simeck48_ct`: `f3cf25e33b36`
  - `simeck64_ct`: `45ce69025f7ab7ed`
  - `all_ches2015_kats_ok`: `True`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的复现边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper yang2015simeck
```
- 关联文件：`src/symagent/analysis/paper_repro_batch3.py`、`src/symagent/analysis/paper_repro_suite.py`

---
name: paper-heys2002-tutorial-ld
description: "Paper reproduction playbook for Howard M. Heys (2002, heys2002tutorial-linear-differential) - A Tutorial on Linear and Differential Cryptanalysis"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, PRESENT, 1.1-A, heys2002tutorial-linear-differential]
---

# 论文复现指南：A Tutorial on Linear and Differential Cryptanalysis（2002）

## 1. 论文信息与边界声明
- **论文**：Howard M. Heys, *"A Tutorial on Linear and Differential Cryptanalysis"*（Cryptologia 26(3)，2002，库内 slug `heys2002tutorial-linear-differential`，链接 `https://doi.org/10.1080/0161-110291890885`）。
- **分类与目标原语**：`1.1-A`｜涉及原语：`present`。
- **严格边界**：精确计算 Heys 教学 SPN 4-bit S 盒的完整 DDT（DU=8）与 LAT（max|W|=12, NL=2），复现教学示例的高概率差分与高偏差线性特征。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
- **摘要与核心机制**：以 SPN 为例逐步讲解差分与线性密码分析的直觉、概率/偏差计算和密钥恢复，是入门与教学实验的经典教程。

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch5.py`）运行确定性复现例程，记录全部实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper heys2002tutorial-linear-differential`，实测耗时 `0.002s`）：
  - `heys_sbox_du`: `8`
  - `heys_sbox_max_walsh`: `12`
  - `heys_sbox_nl`: `2`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的严格边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper heys2002tutorial-linear-differential
```
- 关联文件：`src/symagent/analysis/paper_repro_batch5.py`、`src/symagent/analysis/paper_repro_suite.py`

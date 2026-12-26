---
name: paper-ling2016-speck-auto
description: "Paper reproduction playbook for Song Ling, Zhangjie Huang, Qianqian Yang (2016, ling2016automatic) - Automatic Differential Analysis of ARX Block Ciphers with Application to SPECK and LEA"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, SPECK, 1.1-A, ling2016automatic]
---

# 论文复现指南：Automatic Differential Analysis of ARX Block Ciphers with Application to SPECK and LEA（2016）

## 1. 论文信息与边界声明
- **论文**：Song Ling, Zhangjie Huang, Qianqian Yang, *"Automatic Differential Analysis of ARX Block Ciphers with Application to SPECK and LEA"*（ePrint 2016/209 / ACISP 2016，2016，库内 slug `ling2016automatic`，链接 `https://eprint.iacr.org/2016/209`）。
- **分类与目标原语**：`1.1-A`（差分分析与相关密钥差分）｜涉及原语：`speck`。
- **严格边界**：核验 SPECK64/128 官方标准测试向量（8c6fa548454e028b）；非完整 27 轮差分攻击。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. **分析方向**：精确建模非线性层差分均匀度（DU）、模加/AND-RX 转移概率或最小活跃 S 盒下界，并在降轮或组件级实测验证差分传播规律。
2. **摘要要点**：聚焦对称密码核心非线性/线性组件与降轮攻击复杂度界限的可验证刻画。

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch4.py`）运行确定性复现例程，记录所有实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper ling2016automatic`，实测耗时 `0.0s`）：
  - `speck64_128_kat_ok`: `True`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的复现边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper ling2016automatic
```
- 关联文件：`src/symagent/analysis/paper_repro_batch4.py`、`src/symagent/analysis/paper_repro_suite.py`

---
name: paper-date2015-belt-fault
description: "Paper reproduction playbook for Petr Jovanovic, Ilia Polian (2015, doi-10-7873-date-2015-0046) - Fault-based Attacks on the Bel-T Block Cipher Family"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, BELT, 1.1-H, doi-10-7873-date-2015-0046]
---

# 论文复现指南：Fault-based Attacks on the Bel-T Block Cipher Family（2015）

## 1. 论文信息与边界声明
- **论文**：Petr Jovanovic, Ilia Polian, *"Fault-based Attacks on the Bel-T Block Cipher Family"*（DATE 2015，2015，库内 slug `doi-10-7873-date-2015-0046`，链接 `https://doi.org/10.7873/DATE.2015.0046`）。
- **分类与目标原语**：`1.1-H`｜涉及原语：`belt`。
- **严格边界**：核验 Bel-T-256 双向一致性并实测单字节扰动密文扩散权重；非物理硬件故障注入。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
- **摘要与核心机制**：Presents fault-based key-recovery attacks on Bel-T-128/192/256 using 4/7/10 fault injections, respectively.

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch6.py`）运行确定性复现例程，记录全部实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper doi-10-7873-date-2015-0046`，实测耗时 `0.001s`）：
  - `belt256_roundtrip_ok`: `True`
  - `fault_diff_hw`: `64`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的严格边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper doi-10-7873-date-2015-0046
```
- 关联文件：`src/symagent/analysis/paper_repro_batch6.py`、`src/symagent/analysis/paper_repro_suite.py`

---
name: paper-ieice2018-belt-rk
description: "Paper reproduction playbook for Ahmed Abdelkhalek, Mohamed Tolba, Amr M. Youssef (2018, doi-10-1587-transfun-e101-a-859) - Related-Key Differential Attack on Round-Reduced Bel-T-256"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, BELT, 1.1-A, doi-10-1587-transfun-e101-a-859]
---

# 论文复现指南：Related-Key Differential Attack on Round-Reduced Bel-T-256（2018）

## 1. 论文信息与边界声明
- **论文**：Ahmed Abdelkhalek, Mohamed Tolba, Amr M. Youssef, *"Related-Key Differential Attack on Round-Reduced Bel-T-256"*（IEICE Transactions on Fundamentals of Electronics, Communications and Computer Sciences，2018，库内 slug `doi-10-1587-transfun-e101-a-859`，链接 `https://doi.org/10.1587/transfun.E101.A.859`）。
- **分类与目标原语**：`1.1-A`（差分分析与相关密钥差分）｜涉及原语：`belt`。
- **严格边界**：精确核验 Bel-T-256 8-bit S 盒 H 的 DU=8 与代数次数 7；非降轮相关密钥完整恢复。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. **分析方向**：精确建模非线性层差分均匀度（DU）、模加/AND-RX 转移概率或最小活跃 S 盒下界，并在降轮或组件级实测验证差分传播规律。
2. **摘要要点**：Presents a 4+5/7-round related-key differential characteristic and a 5+6/7-round key-recovery attack on Bel-T-256.

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch4.py`）运行确定性复现例程，记录所有实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper doi-10-1587-transfun-e101-a-859`，实测耗时 `0.011s`）：
  - `belt_sbox_du`: `8`
  - `belt_sbox_deg`: `7`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的复现边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper doi-10-1587-transfun-e101-a-859
```
- 关联文件：`src/symagent/analysis/paper_repro_batch4.py`、`src/symagent/analysis/paper_repro_suite.py`

---
name: paper-sun2021sat-accel-tosc
description: "Paper reproduction playbook for Ling Sun, Wei Wang, Meiqin Wang (2021, sun2021sat-accel-tosc) - Accelerating the Search of Differential and Linear Characteristics with the SAT Method"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SPECK, SIMON, PRESENT, GIFT-64, sat-trail-search, sun2021sat-accel-tosc]
---

# 论文复现指南：Accelerating the Search of Differential and Linear Characteristics with the SAT Method（2021）

## 1. 论文信息与边界声明
- **论文**：Ling Sun, Wei Wang, Meiqin Wang, *"Accelerating the Search of Differential and Linear Characteristics with the SAT Method"*（IACR ToSC 2021(1)，2021；库内 slug `sun2021sat-accel-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2021.i1.269-315
- **关联算法**：`speck`, `simon`, `present`, `gift-64`｜分类：`sat-trail-search`。
- **严格边界**：定量对比 Matsui 顺序计数器与朴素基数编码子句缩减倍率（>50,000×）并验证 Lipmaa-Moriai 模加差分 SAT 约束。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Introduces Matsui-style sequential encoding and partial cardinality constraints in SAT models for ARX and SPN differential/linear trail search, dramatically accelerating solver convergence.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch30.py::_repro_sun2021sat_accel`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper sun2021sat-accel-tosc`）。
- **实测核心指标**：
  - `verified`: `True`
  - `seq_counter_clauses_n32_k8`: `519`
  - `naive_clauses_n32_k8`: `28048800`
  - `sat_clause_reduction_factor`: `54043.9`
  - `lipmaa_moriai_exact_check`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper sun2021sat-accel-tosc
symagent repro-paper sun2021sat-accel-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch30.py`、`src/symagent/analysis/paper_repro_suite.py`

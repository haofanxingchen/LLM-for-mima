---
name: paper-delaune2020fastest-boom-tosc
description: "Paper reproduction playbook for Stéphanie Delaune, Patrick Derbez, Mathieu Vavrille (2020, delaune2020fastest-boom-tosc) - Catching the Fastest Boomerangs - Application to SKINNY"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SKINNY, DEOXYS, CRAFT, boomerang-rectangle, delaune2020fastest-boom-tosc]
---

# 论文复现指南：Catching the Fastest Boomerangs - Application to SKINNY（2020）

## 1. 论文信息与边界声明
- **论文**：Stéphanie Delaune, Patrick Derbez, Mathieu Vavrille, *"Catching the Fastest Boomerangs - Application to SKINNY"*（IACR ToSC 2020(4)，2020；库内 slug `delaune2020fastest-boom-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2020.i4.104-129
- **关联算法**：`skinny`, `deoxys`, `craft`｜分类：`boomerang-rectangle`。
- **严格边界**：计算 SKINNY 4-bit S 盒完整 BCT（均匀度 16，统计概率 1 回旋镖切换数）并实测 SKINNY-64/128 可逆性。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Formulates a two-step CP/MILP boomerang distinguisher search incorporating exact BCT/UBCT/LBCT probabilities, finding optimal 18-to-22-round boomerang/rectangle attacks on SKINNY.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch30.py::_repro_delaune2020fastest_boom`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper delaune2020fastest-boom-tosc`）。
- **实测核心指标**：
  - `verified`: `True`
  - `skinny_s4_bct_uniformity`: `16`
  - `skinny_s4_prob1_boomerang_switches`: `2`
  - `skinny_64_128_roundtrip_ok`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper delaune2020fastest-boom-tosc
symagent repro-paper delaune2020fastest-boom-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch30.py`、`src/symagent/analysis/paper_repro_suite.py`

---
name: paper-hadipour2024dl-boom-crypto
description: "Paper reproduction playbook for Hosein Hadipour, Patrick Derbez, Maria Eichlseder (2024, hadipour2024dl-boom-crypto) - Revisiting Differential-Linear Attacks via a Boomerang Perspective"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, ASCON, SERPENT, SKINNY, PRESENT, differential-linear-boomerang, hadipour2024dl-boom-crypto]
---

# 论文复现指南：Revisiting Differential-Linear Attacks via a Boomerang Perspective（2024）

## 1. 论文信息与边界声明
- **论文**：Hosein Hadipour, Patrick Derbez, Maria Eichlseder, *"Revisiting Differential-Linear Attacks via a Boomerang Perspective"*（CRYPTO 2024，2024；库内 slug `hadipour2024dl-boom-crypto`）。
- **原始链接**：https://doi.org/10.1007/978-3-031-68385-5_2
- **关联算法**：`ascon`, `serpent`, `skinny`, `present`｜分类：`differential-linear-boomerang`。
- **严格边界**：精确计算 PRESENT S 盒完整 BCT（均匀度 16）与 DLCT（最大幅值 8）及边界恒等式。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Unifies differential-linear cryptanalysis and boomerang connectivity tables (DLCT/BCT), enabling tighter correlation estimation and automated MILP/CP search for ARX and SPN ciphers.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch30.py::_repro_hadipour2024dl_boom`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.002s`（命令：`symagent repro-paper hadipour2024dl-boom-crypto`）。
- **实测核心指标**：
  - `verified`: `True`
  - `present_bct_uniformity`: `16`
  - `present_dlct_max_abs`: `8`
  - `dlct_boundary_identities_ok`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper hadipour2024dl-boom-crypto
symagent repro-paper hadipour2024dl-boom-crypto --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch30.py`、`src/symagent/analysis/paper_repro_suite.py`

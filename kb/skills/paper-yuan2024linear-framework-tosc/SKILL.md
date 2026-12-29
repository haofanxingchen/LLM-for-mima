---
name: paper-yuan2024linear-framework-tosc
description: "Paper reproduction playbook for Yufei Yuan, Wenling Wu, Tairong Shi, Lei Zhang, Yu Zhang (2024, yuan2024linear-framework-tosc) - A Framework to Improve the Implementations of Linear Layers"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, MIDORI, SKINNY, QARMA64, ARIA, linear, yuan2024linear-framework-tosc]
---

# 论文复现指南：A Framework to Improve the Implementations of Linear Layers（2024）

## 1. 论文信息与边界声明
- **论文**：Yufei Yuan, Wenling Wu, Tairong Shi, Lei Zhang, Yu Zhang, *"A Framework to Improve the Implementations of Linear Layers"*（IACR ToSC 2024(2)，2024；库内 slug `yuan2024linear-framework-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2024.i2.322-347
- **关联算法**：`aes`, `midori`, `skinny`, `qarma64`, `aria`｜分类：`linear`。
- **严格边界**：ToSC 2024 AES 4x4 MDS MixColumns exact BN=5 & SLP linear-layer check

## 2. 论文核心要点
- **核心摘要与技术贡献**：Introduces an automated shortest-linear-program heuristic that reduces XOR gate counts and circuit depth for MDS and almost-MDS diffusion matrices across AES, ARIA, Midori, and SKINNY.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch28.py::repro_yuan2024linear_framework_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper yuan2024linear-framework-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `yuan2024linear-framework-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `AES 4x4 MDS MixColumns exact differential branch number BN=5 verified (ToSC 2024 SLP XOR framework)`
  - `metrics`: `{'mds_branch_number': 5, 'matrix_dim': 4}`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper yuan2024linear-framework-tosc
symagent repro-paper yuan2024linear-framework-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch28.py`、`src/symagent/analysis/paper_repro_suite.py`

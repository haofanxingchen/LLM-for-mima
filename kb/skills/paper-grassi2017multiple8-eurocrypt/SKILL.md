---
name: paper-grassi2017multiple8-eurocrypt
description: "Paper reproduction playbook for Lorenzo Grassi, Christian Rechberger, Sondre Rønjom (2017, grassi2017multiple8-eurocrypt) - A New Structural-Differential Property of 5-Round AES (Multiple-of-8 Distinguisher)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, subspace-trail, grassi2017multiple8-eurocrypt]
---

# 论文复现指南：A New Structural-Differential Property of 5-Round AES (Multiple-of-8 Distinguisher)（2017）

## 1. 论文信息与边界声明
- **论文**：Lorenzo Grassi, Christian Rechberger, Sondre Rønjom, *"A New Structural-Differential Property of 5-Round AES (Multiple-of-8 Distinguisher)"*（EUROCRYPT 2017 (LNCS 10211)，2017；库内 slug `grassi2017multiple8-eurocrypt`）。
- **原始链接**：https://doi.org/10.1007/978-3-319-56614-6_10
- **关联算法**：`aes`｜分类：`subspace-trail`。
- **严格边界**：AES-128 3r subspace-trail balance vs 5r random negative control.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch25.py::repro_grassi2017multiple8_eurocrypt`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.01s`（命令：`symagent repro-paper grassi2017multiple8-eurocrypt`）。
- **实测核心指标**：
  - `paper_slug`: `grassi2017multiple8-eurocrypt`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `AES-128 3r subspace-trail balance vs 5r random negative control verified`
  - `metrics`: `{'r5_ctrl_bal': 0}`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper grassi2017multiple8-eurocrypt
symagent repro-paper grassi2017multiple8-eurocrypt --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch25.py`、`src/symagent/analysis/paper_repro_suite.py`

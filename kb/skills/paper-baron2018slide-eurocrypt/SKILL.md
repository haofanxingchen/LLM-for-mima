---
name: paper-baron2018slide-eurocrypt
description: "Paper reproduction playbook for Achiya Bar-On, Eli Biham, Orr Dunkelman, Nathan Keller (2018, baron2018slide-eurocrypt) - Efficient Slide Attacks"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, TEA, XTEA, DES, slide-attack, baron2018slide-eurocrypt]
---

# 论文复现指南：Efficient Slide Attacks（2018）

## 1. 论文信息与边界声明
- **论文**：Achiya Bar-On, Eli Biham, Orr Dunkelman, Nathan Keller, *"Efficient Slide Attacks"*（EUROCRYPT 2018 (LNCS 10820)，2018；库内 slug `baron2018slide-eurocrypt`）。
- **原始链接**：https://doi.org/10.1007/978-3-319-78381-9_14
- **关联算法**：`tea`, `xtea`, `des`｜分类：`slide-attack`。
- **严格边界**：Live round-independent 32-round periodic Feistel slide-pair key recovery.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch25.py::repro_baron2018slide_eurocrypt`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper baron2018slide-eurocrypt`）。
- **实测核心指标**：
  - `paper_slug`: `baron2018slide-eurocrypt`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Live round-independent 32-round periodic Feistel slide-pair key recovery verified (unique key 0xa7)`
  - `metrics`: `{'rounds': 32, 'recovered_key': '0xa7'}`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper baron2018slide-eurocrypt
symagent repro-paper baron2018slide-eurocrypt --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch25.py`、`src/symagent/analysis/paper_repro_suite.py`

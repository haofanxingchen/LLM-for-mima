---
name: paper-baron2019dlct-ec
description: "Paper reproduction playbook for Achiya Bar-On, Orr Dunkelman, Nathan Keller, Ariel Weizman (2019, baron2019dlct-ec) - Differential-Linear Connectivity Table (DLCT) and Unified Differential-Linear Cryptanalysis"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, PRESENT, GIFT, SKINNY, AES, SM4, 1.1-D, baron2019dlct-ec]
---

# 论文复现指南：Differential-Linear Connectivity Table (DLCT) and Unified Differential-Linear Cryptanalysis（2019）

## 1. 论文信息与边界声明
- **论文**：Achiya Bar-On, Orr Dunkelman, Nathan Keller, Ariel Weizman, *"Differential-Linear Connectivity Table (DLCT) and Unified Differential-Linear Cryptanalysis"*（EUROCRYPT 2019 (LNCS 11476)，2019；库内 slug `baron2019dlct-ec`）。
- **原始链接**：https://doi.org/10.1007/978-3-030-17653-2_16
- **关联算法**：`present`, `gift`, `skinny`, `aes`, `sm4`｜分类：`1.1-D`。
- **严格边界**：Computes exact Differential-Linear Connectivity Table (DLCT) on PRESENT 4-bit S-box (max |DLCT|=8).

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch22.py::repro_baron2019dlct_ec`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper baron2019dlct-ec`）。
- **实测核心指标**：
  - `paper_slug`: `baron2019dlct-ec`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Exact DLCT on PRESENT 4-bit S-box verified (max |DLCT| = 8, |corr| = 1.0)`
  - `metrics`: `{'present_max_abs_dlct': 8}`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper baron2019dlct-ec
symagent repro-paper baron2019dlct-ec --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch22.py`、`src/symagent/analysis/paper_repro_suite.py`

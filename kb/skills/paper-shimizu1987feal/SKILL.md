---
name: paper-shimizu1987feal
description: "Paper reproduction playbook for Akihiro Shimizu, Shoji Miyaguchi (1987, shimizu1987feal) - Fast Data Encipherment Algorithm FEAL"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, FEAL, block-cipher-feistel, shimizu1987feal]
---

# 论文复现指南：Fast Data Encipherment Algorithm FEAL（1987）

## 1. 论文信息与边界声明
- **论文**：Akihiro Shimizu, Shoji Miyaguchi, *"Fast Data Encipherment Algorithm FEAL"*（EUROCRYPT 1987 (LNCS 304, pp. 267-278)，1987；库内 slug `shimizu1987feal`）。
- **原始链接**：https://doi.org/10.1007/3-540-39118-5_24
- **关联算法**：`feal`｜分类：`block-cipher/feistel`。
- **严格边界**：FEAL-8 official Shimizu-Miyaguchi KAT verification and FEAL-4/FEAL-8 encrypt-decrypt roundtrip.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Introduces NTT's software-oriented 64-bit Feistel cipher FEAL (FEAL-4 / FEAL-8) built purely on bytewise modular addition, 2-bit left rotation, and XOR (S0/S1 boxes).

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch16.py::repro_shimizu1987feal`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper shimizu1987feal`）。
- **实测核心指标**：
  - `feal8_official_kat_match`: `True`
  - `feal8_roundtrip_ok`: `True`
  - `feal4_roundtrip_ok`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- FEAL-4/FEAL-8 的 f 函数末步旋转 2 位且带 0/1 进位常量 (S0/S1)，历史线性与差分破译对端序与初始/终末白化异或顺序极为敏感。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper shimizu1987feal
symagent repro-paper shimizu1987feal --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch16.py`、`src/symagent/analysis/paper_repro_suite.py`

---
name: paper-hu2023hodl-ascon-ac
description: "Paper reproduction playbook for Kai Hu, Thomas Peyrin, Quan Quan Tan, Trevor Yap (2023, hu2023hodl-ascon-ac) - Revisiting Higher-Order Differential-Linear Attacks from an Algebraic Perspective"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, ASCON, ASCON-PRF, XOODYAK, differential-linear, hu2023hodl-ascon-ac]
---

# 论文复现指南：Revisiting Higher-Order Differential-Linear Attacks from an Algebraic Perspective（2023）

## 1. 论文信息与边界声明
- **论文**：Kai Hu, Thomas Peyrin, Quan Quan Tan, Trevor Yap, *"Revisiting Higher-Order Differential-Linear Attacks from an Algebraic Perspective"*（ASIACRYPT 2023，2023；库内 slug `hu2023hodl-ascon-ac`）。
- **原始链接**：https://doi.org/10.1007/978-981-99-8727-6_14
- **关联算法**：`ascon`, `ascon-prf`, `xoodyak`｜分类：`differential-linear`。
- **严格边界**：ASIACRYPT 2023 HODL on Ascon: Ascon-PrfShort & 3r Ascon-p[3] cube check

## 2. 论文核心要点
- **核心摘要与技术贡献**：Recasts higher-order differential-linear attacks through algebraic normal forms and cube-like correlations, mounting 5- and 6-round distinguishers against Ascon and Xoodoo.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch29.py::repro_hu2023hodl_ascon_ac`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.004s`（命令：`symagent repro-paper hu2023hodl-ascon-ac`）。
- **实测核心指标**：
  - `paper_slug`: `hu2023hodl-ascon-ac`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `ASIACRYPT 2023 Hu-Peyrin-Tan-Yap HODL on Ascon: Ascon-PrfShort 128-bit PRF & 3r Ascon-p[3] algebraic cube verified`
  - `metrics`: `{'ascon_prfshort_hex': 'e6bbace0b36a31e953fa00c8362520ce', 'ascon_3r_cube_verified': True}`

## 4. 复现注意事项与易错陷阱
- CT-RSA 2024 Ascon-Prf 使用 12 轮 Ascon-p[12]、256-bit 吸收速率与专用 IV 0x80808c0000000000，支持任意长度 PRF 输出且彻底免疫固定 IV 线性异或伪造。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper hu2023hodl-ascon-ac
symagent repro-paper hu2023hodl-ascon-ac --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch29.py`、`src/symagent/analysis/paper_repro_suite.py`

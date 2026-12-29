---
name: paper-belkheyar2025chilow-ec
description: "Paper reproduction playbook for Yanis Belkheyar, Patrick Derbez, Shibam Ghosh, Gregor Leander, Silvia Mella, Léo Perrin, Shahram Rasoolzadeh, Lukas Stennes, Siwei Sun, Gilles Van Assche, Damian Vizár (2025, belkheyar2025chilow-ec) - ChiLow and ChiChi: New Constructions for Code Encryption"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, ASCON, QARMA64, algebraic, belkheyar2025chilow-ec]
---

# 论文复现指南：ChiLow and ChiChi: New Constructions for Code Encryption（2025）

## 1. 论文信息与边界声明
- **论文**：Yanis Belkheyar, Patrick Derbez, Shibam Ghosh, Gregor Leander, Silvia Mella, Léo Perrin, Shahram Rasoolzadeh, Lukas Stennes, Siwei Sun, Gilles Van Assche, Damian Vizár, *"ChiLow and ChiChi: New Constructions for Code Encryption"*（EUROCRYPT 2025，2025；库内 slug `belkheyar2025chilow-ec`）。
- **原始链接**：https://eprint.iacr.org/2025/308
- **关联算法**：`ascon`, `qarma64`｜分类：`algebraic`。
- **严格边界**：EUROCRYPT 2025 ChiLow/ChiChi 8-bit quadratic bijection chi_3||chi_5 proof

## 2. 论文核心要点
- **核心摘要与技术贡献**：Introduces the ChiChi quadratic nonlinear layer family and the ultra-low-latency tweakable block cipher ChiLow (sub-280ps decryption) tailored for microcontroller embedded code encryption.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch29.py::repro_belkheyar2025chilow_ec`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper belkheyar2025chilow-ec`）。
- **实测核心指标**：
  - `paper_slug`: `belkheyar2025chilow-ec`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `EUROCRYPT 2025 ChiLow / ChiChi: 8-bit even-dimension quadratic bijection chi_3||chi_5 (256/256 states) verified`
  - `metrics`: `{'chichi_bits': 8, 'bijective_states': 256, 'algebraic_degree': 2}`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper belkheyar2025chilow-ec
symagent repro-paper belkheyar2025chilow-ec --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch29.py`、`src/symagent/analysis/paper_repro_suite.py`

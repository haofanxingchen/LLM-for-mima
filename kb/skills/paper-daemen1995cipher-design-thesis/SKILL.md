---
name: paper-daemen1995cipher-design-thesis
description: "Paper reproduction playbook for Joan Daemen (1995, daemen1995cipher-design-thesis) - Cipher and Hash Function Design: Strategies Based on Linear and Differential Cryptanalysis"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, NOEKEON, AES, SHA3, monograph-wide-trail, daemen1995cipher-design-thesis]
---

# 论文复现指南：Cipher and Hash Function Design: Strategies Based on Linear and Differential Cryptanalysis（1995）

## 1. 论文信息与边界声明
- **论文**：Joan Daemen, *"Cipher and Hash Function Design: Strategies Based on Linear and Differential Cryptanalysis"*（PhD Thesis, Katholieke Universiteit Leuven，1995；库内 slug `daemen1995cipher-design-thesis`）。
- **原始链接**：https://jda.noekeon.org/JDaemen-PhD.pdf
- **关联算法**：`noekeon`, `aes`, `sha3`｜分类：`monograph/wide-trail`。
- **严格边界**：CP-SAT verification of Wide Trail active S-box growth across 1-round vs 2-round NOEKEON-128.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Seminal doctoral dissertation introducing the Wide Trail Strategy, chi nonlinear mapping (later powering Keccak/SHA-3 and Ascon), and provable multi-round active S-box lower bounds.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch18.py::repro_daemen1995cipher_design_thesis`（确定性实时计算与自动断言核验）。
- **实测耗时**：`4.144s`（命令：`symagent repro-paper daemen1995cipher-design-thesis`）。
- **实测核心指标**：
  - `noekeon_1r_active`: `1`
  - `noekeon_2r_active`: `4`
  - `wide_trail_growth_verified`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper daemen1995cipher-design-thesis
symagent repro-paper daemen1995cipher-design-thesis --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch18.py`、`src/symagent/analysis/paper_repro_suite.py`

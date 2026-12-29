---
name: paper-chen2025aes-hashing-asiacrypt
description: "Paper reproduction playbook for Shiyao Chen, Jian Guo, Eik List, Danping Shi, Tianyu Zhang (2025, chen2025aes-hashing-asiacrypt) - Scrutinizing the Security of AES-Based Hashing and One-Way Functions"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, hash-rebound, chen2025aes-hashing-asiacrypt]
---

# 论文复现指南：Scrutinizing the Security of AES-Based Hashing and One-Way Functions（2025）

## 1. 论文信息与边界声明
- **论文**：Shiyao Chen, Jian Guo, Eik List, Danping Shi, Tianyu Zhang, *"Scrutinizing the Security of AES-Based Hashing and One-Way Functions"*（ASIACRYPT 2025 / ePrint 2025/792，2025；库内 slug `chen2025aes-hashing-asiacrypt`）。
- **原始链接**：https://eprint.iacr.org/2025/792
- **关联算法**：`aes`｜分类：`hash-rebound`。
- **严格边界**：实测 AES-128 Davies-Meyer 压缩函数雪崩行为，支撑基于 AES 的单/双分组哈希安全审计。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Audits single-block and double-block AES-based Davies-Meyer/Hirose/PGV compression functions and one-way constructions with improved rebound and MitM cryptanalysis.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch27.py::repro_chen2025aes_hashing_asiacrypt`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper chen2025aes-hashing-asiacrypt`）。
- **实测核心指标**：
  - `paper_slug`: `chen2025aes-hashing-asiacrypt`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `AES-128 Davies-Meyer compression function avalanche verified for AES-based hashing audit`
  - `metrics`: `{'dm1_hex': 'fde4fbae4a09e020eff722969f83832b', 'dm2_hex': '6f6a89e4d5480033a6ee6b823d05df7c'}`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper chen2025aes-hashing-asiacrypt
symagent repro-paper chen2025aes-hashing-asiacrypt --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch27.py`、`src/symagent/analysis/paper_repro_suite.py`

---
name: paper-jean2015joltik
description: "Paper reproduction playbook for Jérémy Jean, Ivica Nikolić, Thomas Peyrin (2015, jean2015joltik) - Joltik v1.3: Lightweight Tweakable Block Cipher"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, JOLTIK, 1.1-K, jean2015joltik]
---

# 论文复现指南：Joltik v1.3: Lightweight Tweakable Block Cipher（2015）

## 1. 论文信息与边界声明
- **论文**：Jérémy Jean, Ivica Nikolić, Thomas Peyrin, *"Joltik v1.3: Lightweight Tweakable Block Cipher"*（CAESAR Competition Round 2 Specification, 2015，2015；库内 slug `jean2015joltik`）。
- **原始链接**：https://competitions.cr.yp.to/round2/joltikv13.pdf
- **关联算法**：`joltik`｜分类：`1.1-K`。
- **严格边界**：Verifies Joltik-BC involutive GF(2^4) Hadamard MDS (BN=5) and 2-round SPN differential hull (5 active S-boxes).

## 2. 论文核心要点
- **核心摘要与技术贡献**：Specifies Joltik-BC-64-64 (24 rounds) and Joltik-BC-64-128 (32 rounds), a 4-bit nibble lightweight TWEAKEY SPN combining Piccolo's optimal 4-bit S-box with an involutive Hadamard MDS matrix over GF(2^4).

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch19.py::repro_jean2015joltik`（确定性实时计算与自动断言核验）。
- **实测耗时**：`2.109s`（命令：`symagent repro-paper jean2015joltik`）。
- **实测核心指标**：
  - `mds_verified`: `True`
  - `mds_involutive`: `True`
  - `joltik_2r_active_sboxes`: `5`
  - `joltik_2r_hull_verified`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper jean2015joltik
symagent repro-paper jean2015joltik --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch19.py`、`src/symagent/analysis/paper_repro_suite.py`

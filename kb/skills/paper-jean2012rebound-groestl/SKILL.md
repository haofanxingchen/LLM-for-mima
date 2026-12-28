---
name: paper-jean2012rebound-groestl
description: "Paper reproduction playbook for Jérémy Jean, María Naya-Plasencia, Thomas Peyrin (2012, jean2012rebound-groestl) - Improved Rebound Attack on the Finalist Grøstl"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, GROESTL, rebound-hash, jean2012rebound-groestl]
---

# 论文复现指南：Improved Rebound Attack on the Finalist Grøstl（2012）

## 1. 论文信息与边界声明
- **论文**：Jérémy Jean, María Naya-Plasencia, Thomas Peyrin, *"Improved Rebound Attack on the Finalist Grøstl"*（FSE 2012 (LNCS 7549, pp. 110-126)，2012；库内 slug `jean2012rebound-groestl`）。
- **原始链接**：https://doi.org/10.1007/978-3-642-34047-5_7
- **关联算法**：`groestl`｜分类：`rebound/hash`。
- **严格边界**：Grøstl 6-round Rebound Super-Sbox degree-of-freedom analysis and concrete inbound pair solver.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Improves rebound and Super-Sbox merging on SHA-3 finalist Grøstl-256 and Grøstl-512, lowering complexity for 7/8-round semi-free-start collisions and 10-round P512 distinguishers.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch18.py::repro_jean2012rebound_groestl`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper jean2012rebound-groestl`）。
- **实测核心指标**：
  - `cipher`: `groestl`
  - `total_rounds_analyzed`: `6`
  - `inbound_dof_bits`: `None`
  - `outbound_prob_log2`: `-112.0`
  - `concrete_inbound_pair_verified`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper jean2012rebound-groestl
symagent repro-paper jean2012rebound-groestl --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch18.py`、`src/symagent/analysis/paper_repro_suite.py`

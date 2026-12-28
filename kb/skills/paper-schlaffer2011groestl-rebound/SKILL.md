---
name: paper-schlaffer2011groestl-rebound
description: "Paper reproduction playbook for Martin Schläffer (2011, schlaffer2011groestl-rebound) - Updated Differential Analysis of Grøstl"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, GROESTL, rebound-hash, schlaffer2011groestl-rebound]
---

# 论文复现指南：Updated Differential Analysis of Grøstl（2011）

## 1. 论文信息与边界声明
- **论文**：Martin Schläffer, *"Updated Differential Analysis of Grøstl"*（IACR ePrint 2011/247 (SHA-3 Finalist Grøstl Analysis)，2011；库内 slug `schlaffer2011groestl-rebound`）。
- **原始链接**：https://eprint.iacr.org/2011/247
- **关联算法**：`groestl`｜分类：`rebound/hash`。
- **严格边界**：Grøstl-256 digest verification + 7-round rebound truncated-differential outbound probability evaluation.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Provides comprehensive updated rebound differential bounds on SHA-3 finalist Grøstl-256 and Grøstl-512 permutations (up to 10 rounds of P512 and 7 rounds of P256).

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch18.py::repro_schlaffer2011groestl_rebound`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.023s`（命令：`symagent repro-paper schlaffer2011groestl-rebound`）。
- **实测核心指标**：
  - `groestl256_empty_len`: `32`
  - `groestl_7r_rebound_verified`: `True`
  - `outbound_prob_log2`: `-168.0`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper schlaffer2011groestl-rebound
symagent repro-paper schlaffer2011groestl-rebound --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch18.py`、`src/symagent/analysis/paper_repro_suite.py`

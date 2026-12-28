---
name: paper-mcgrew2004gcm-ghash
description: "Paper reproduction playbook for David A. McGrew, John Viega (2004, mcgrew2004gcm-ghash) - The Security and Performance of the Galois/Counter Mode (GCM) of Operation"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, GHASH, AES-GCM, 1.1-K, mcgrew2004gcm-ghash]
---

# 论文复现指南：The Security and Performance of the Galois/Counter Mode (GCM) of Operation（2004）

## 1. 论文信息与边界声明
- **论文**：David A. McGrew, John Viega, *"The Security and Performance of the Galois/Counter Mode (GCM) of Operation"*（INDOCRYPT 2004, LNCS 3348, pp. 343-355，2004；库内 slug `mcgrew2004gcm-ghash`）。
- **原始链接**：https://doi.org/10.1007/978-3-540-30556-9_27
- **关联算法**：`ghash`, `aes-gcm`｜分类：`1.1-K`。
- **严格边界**：Verifies NIST SP 800-38D GHASH Test Case 2 and exact GF(2^128) Horner polynomial linearity.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Defines Galois/Counter Mode (GCM) and the GHASH GF(2^128) universal polynomial hash function standardized in NIST SP 800-38D, establishing parallelizable authenticated encryption and analyzing nonce-respecting security bounds.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch19.py::repro_mcgrew2004gcm_ghash`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper mcgrew2004gcm-ghash`）。
- **实测核心指标**：
  - `nist_case2_ghash_ok`: `True`
  - `horner_linearity_exact`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper mcgrew2004gcm-ghash
symagent repro-paper mcgrew2004gcm-ghash --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch19.py`、`src/symagent/analysis/paper_repro_suite.py`

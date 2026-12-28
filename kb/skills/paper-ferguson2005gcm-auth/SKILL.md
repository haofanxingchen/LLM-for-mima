---
name: paper-ferguson2005gcm-auth
description: "Paper reproduction playbook for Niels Ferguson (2005, ferguson2005gcm-auth) - Authentication Weaknesses in GCM"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, GHASH, AES-GCM, 1.1-F, ferguson2005gcm-auth]
---

# 论文复现指南：Authentication Weaknesses in GCM（2005）

## 1. 论文信息与边界声明
- **论文**：Niels Ferguson, *"Authentication Weaknesses in GCM"*（NIST CSRC Comments on SP 800-38D, 2005，2005；库内 slug `ferguson2005gcm-auth`）。
- **原始链接**：https://csrc.nist.gov/csrc/media/projects/block-cipher-techniques/documents/bcm/comments/cwc-gcm/ferguson2.pdf
- **关联算法**：`ghash`, `aes-gcm`｜分类：`1.1-F`。
- **严格边界**：Demonstrates GF(2^128) Frobenius H^{2^k} linear differential propagation exploited in short-tag GCM forgery.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Demonstrates how short authentication tags (e.g., 32/64-bit) combined with long messages in GCM/GHASH leak linear equations on the GF(2^128) authentication key H, allowing iterative key recovery and repeated forgeries.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch19.py::repro_ferguson2005gcm_auth`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper ferguson2005gcm-auth`）。
- **实测核心指标**：
  - `frobenius_h4_linearity_exact`: `True`
  - `expected_diff_hex`: `ca45ecb9a45ec8a2f256e11f220638b2`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper ferguson2005gcm-auth
symagent repro-paper ferguson2005gcm-auth --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch19.py`、`src/symagent/analysis/paper_repro_suite.py`

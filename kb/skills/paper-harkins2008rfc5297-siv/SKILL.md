---
name: paper-harkins2008rfc5297-siv
description: "Paper reproduction playbook for Dan Harkins (2008, harkins2008rfc5297-siv) - Synthetic Initialization Vector (SIV) Authenticated Encryption Using the Advanced Encryption Standard (AES) (RFC 5297)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES-SIV, AES-256-SIV, SM4-SIV, mrae-standard, harkins2008rfc5297-siv]
---

# 论文复现指南：Synthetic Initialization Vector (SIV) Authenticated Encryption Using the Advanced Encryption Standard (AES) (RFC 5297)（2008）

## 1. 论文信息与边界声明
- **论文**：Dan Harkins, *"Synthetic Initialization Vector (SIV) Authenticated Encryption Using the Advanced Encryption Standard (AES) (RFC 5297)"*（IETF RFC 5297，2008；库内 slug `harkins2008rfc5297-siv`）。
- **原始链接**：https://doi.org/10.17487/RFC5297
- **关联算法**：`aes-siv`, `aes-256-siv`, `sm4-siv`｜分类：`mrae-standard`。
- **严格边界**：验证 RFC 5297 AES-SIV-512 确定性合成 IV、双 AES-256 密钥加解密往返与 AAD 隔离。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Specifies RFC 5297 AES-SIV-256/384/512 deterministic misuse-resistant authenticated encryption combining S2V (CMAC-based PRF) and AES-CTR with dual independent keys.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch32.py::_repro_harkins2008rfc5297`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.002s`（命令：`symagent repro-paper harkins2008rfc5297-siv`）。
- **实测核心指标**：
  - `verified`: `True`
  - `siv512_deterministic_and_aad_isolated`: `True`

## 4. 复现注意事项与易错陷阱
- IETF RFC 5297 AES-SIV-512（512-bit 双密钥）严格免疫 Nonce 重用密钥流泄露，但确定性模式会暴露完全相同明文的相等性且须保证 K1≠K2。
- SM4-SIV-256（RFC 5297 风格 S2V+CTR）采用 32B 拆分双密钥实现确定性抗 Nonce 重用 AEAD，但需严格保证 K1≠K2 且重复 Nonce 仍会泄露完全相同明文的相等性。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper harkins2008rfc5297-siv
symagent repro-paper harkins2008rfc5297-siv --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch32.py`、`src/symagent/analysis/paper_repro_suite.py`

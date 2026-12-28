---
name: paper-rogaway2006siv
description: "Paper reproduction playbook for Phillip Rogaway, Thomas Shrimpton (2006, rogaway2006siv) - A Provable-Security Treatment of the Key-Wrap Problem"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES-SIV, AES-CMAC, 1.1-K, rogaway2006siv]
---

# 论文复现指南：A Provable-Security Treatment of the Key-Wrap Problem（2006）

## 1. 论文信息与边界声明
- **论文**：Phillip Rogaway, Thomas Shrimpton, *"A Provable-Security Treatment of the Key-Wrap Problem"*（EUROCRYPT 2006, LNCS 4004, pp. 373-390，2006；库内 slug `rogaway2006siv`）。
- **原始链接**：https://doi.org/10.1007/11761679_23
- **关联算法**：`aes-siv`, `aes-cmac`｜分类：`1.1-K`。
- **严格边界**：Verifies RFC 5297 Appendix A.1 AES-SIV and proves absence of keystream XOR leakage under nonce reuse.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Formalizes Deterministic Authenticated Encryption (DAE) and Misuse-Resistant AE (MRAE), introducing the SIV (Synthetic IV) construction standardized in IETF RFC 5297 (AES-SIV) combining S2V CMAC-PRF with CTR encryption.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch19.py::repro_rogaway2006siv`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper rogaway2006siv`）。
- **实测核心指标**：
  - `rfc5297_a1_ok`: `True`
  - `synthetic_iv_differs_on_1bit_pt`: `True`
  - `ciphertext_xor_hamming_bits_under_nonce_reuse`: `57`
  - `no_keystream_xor_leak`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper rogaway2006siv
symagent repro-paper rogaway2006siv --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch19.py`、`src/symagent/analysis/paper_repro_suite.py`

---
name: paper-aumasson2017serious-cryptography
description: "Paper reproduction playbook for Jean-Philippe Aumasson (2017, aumasson2017serious-cryptography) - Serious Cryptography: A Practical Introduction to Modern Encryption"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SIPHASH, BLAKE2B, textbook-modern, aumasson2017serious-cryptography]
---

# 论文复现指南：Serious Cryptography: A Practical Introduction to Modern Encryption（2017）

## 1. 论文信息与边界声明
- **论文**：Jean-Philippe Aumasson, *"Serious Cryptography: A Practical Introduction to Modern Encryption"*（No Starch Press (ISBN 978-1-59327-826-7)，2017；库内 slug `aumasson2017serious-cryptography`）。
- **原始链接**：https://nostarch.com/seriouscrypto
- **关联算法**：`siphash`, `blake2b`｜分类：`textbook/modern`。
- **严格边界**：Live verification of SipHash-2-4 and BLAKE2b official reference vectors featured in Serious Cryptography.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Modern practitioner textbook covering AES, ChaCha20-Poly1305, AES-GCM, BLAKE2, SipHash, SHA-3, and common symmetric misuse vulnerabilities such as nonce reuse and padding oracles.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch18.py::repro_aumasson2017serious_cryptography`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper aumasson2017serious-cryptography`）。
- **实测核心指标**：
  - `siphash_empty_tag`: `310e0edd47db6f72`
  - `blake2b_abc_match`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper aumasson2017serious-cryptography
symagent repro-paper aumasson2017serious-cryptography --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch18.py`、`src/symagent/analysis/paper_repro_suite.py`

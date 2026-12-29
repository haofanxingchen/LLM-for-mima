---
name: paper-raeburn2005rfc3962-cts
description: "Paper reproduction playbook for Kenneth Raeburn (2005, raeburn2005rfc3962-cts) - Advanced Encryption Standard (AES) Encryption for Kerberos 5"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES-CBC-CTS, AES, PBKDF2-SHA1, mode-cryptanalysis, raeburn2005rfc3962-cts]
---

# 论文复现指南：Advanced Encryption Standard (AES) Encryption for Kerberos 5（2005）

## 1. 论文信息与边界声明
- **论文**：Kenneth Raeburn, *"Advanced Encryption Standard (AES) Encryption for Kerberos 5"*（IETF RFC 3962，2005；库内 slug `raeburn2005rfc3962-cts`）。
- **原始链接**：https://www.rfc-editor.org/rfc/rfc3962
- **关联算法**：`aes-cbc-cts`, `aes`, `pbkdf2-sha1`｜分类：`mode-cryptanalysis`。
- **严格边界**：RFC 3962 Appendix B Kerberos 5 AES-CBC-CTS 17B exact KAT

## 2. 论文核心要点
- **核心摘要与技术贡献**：Specifies AES-128 and AES-256 encryption profiles for Kerberos 5 using CBC Ciphertext Stealing (CTS / CBC-CS3) for zero-expansion encryption, HMAC-SHA1-96 authentication, and PBKDF2-based string-to-key derivation.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch28.py::repro_raeburn2005rfc3962_cts`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.007s`（命令：`symagent repro-paper raeburn2005rfc3962-cts`）。
- **实测核心指标**：
  - `paper_slug`: `raeburn2005rfc3962-cts`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `IETF RFC 3962 Appendix B Kerberos 5 AES-128-CBC-CTS 17-byte vector c6353568... exact round-trip verified`
  - `metrics`: `{'rfc3962_17b_ct': 'c6353568f2bf8cb4d8a580362da7ff7f97', 'zero_length_expansion': True}`

## 4. 复现注意事项与易错陷阱
- RFC 3962 / NIST SP 800-38A Addendum CBC-CS3 须严格区分整块（n>16 且 n%16==0 时仍交换末两块）与单块（n=16 退化为单块 CBC），无认证标签须外配 HMAC。
- PBKDF2-HMAC-SHA-1 (RFC 6070 / WPA2-PSK 4096 轮) 无内存困难性，极易在 GPU/ASIC 上并行字典爆破；新系统必须迁移至 Argon2id 或 scrypt。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper raeburn2005rfc3962-cts
symagent repro-paper raeburn2005rfc3962-cts --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch28.py`、`src/symagent/analysis/paper_repro_suite.py`

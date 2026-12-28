---
name: paper-josefsson2011rfc6070-pbkdf2
description: "Paper reproduction playbook for Simon Josefsson (2011, josefsson2011rfc6070-pbkdf2) - PKCS #5: Password-Based Key Derivation Function 2 (PBKDF2-HMAC-SHA-1) Test Vectors (RFC 6070)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, PBKDF2-SHA1, HMAC-SHA1, kdf-password, josefsson2011rfc6070-pbkdf2]
---

# 论文复现指南：PKCS #5: Password-Based Key Derivation Function 2 (PBKDF2-HMAC-SHA-1) Test Vectors (RFC 6070)（2011）

## 1. 论文信息与边界声明
- **论文**：Simon Josefsson, *"PKCS #5: Password-Based Key Derivation Function 2 (PBKDF2-HMAC-SHA-1) Test Vectors (RFC 6070)"*（IETF RFC 6070，2011；库内 slug `josefsson2011rfc6070-pbkdf2`）。
- **原始链接**：https://datatracker.ietf.org/doc/html/rfc6070
- **关联算法**：`pbkdf2-sha1`, `hmac-sha1`｜分类：`kdf-password`。
- **严格边界**：Bit-exact RFC 6070 PBKDF2-HMAC-SHA-1 TC1/TC2/TC3 verification.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch25.py::repro_josefsson2011rfc6070_pbkdf2`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.018s`（命令：`symagent repro-paper josefsson2011rfc6070-pbkdf2`）。
- **实测核心指标**：
  - `paper_slug`: `josefsson2011rfc6070-pbkdf2`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `IETF RFC 6070 PBKDF2-HMAC-SHA-1 TC1/TC2/TC3 (c=1/2/4096) verified bit-exact`
  - `metrics`: `{'c4096_exact': True}`

## 4. 复现注意事项与易错陷阱
- PBKDF2-HMAC-SHA-1 (RFC 6070 / WPA2-PSK 4096 轮) 无内存困难性，极易在 GPU/ASIC 上并行字典爆破；新系统必须迁移至 Argon2id 或 scrypt。
- HMAC-SHA-1 (RFC 2202) 块长 B=64 字节；长度超过 64 字节的密钥先经 SHA-1 哈希至 20 字节，故任意超长密钥 K 与其摘要 SHA-1(K) 构成等价密钥类，但单密钥模型仍保 PRF 安全界。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper josefsson2011rfc6070-pbkdf2
symagent repro-paper josefsson2011rfc6070-pbkdf2 --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch25.py`、`src/symagent/analysis/paper_repro_suite.py`

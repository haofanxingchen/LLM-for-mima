---
name: paper-moriarty2017rfc8018-pkcs5
description: "Paper reproduction playbook for Kathleen Moriarty, Burt Kaliski, Andreas Rusch (2017, moriarty2017rfc8018-pkcs5) - PKCS #5: Password-Based Cryptography Specification Version 2.1 (PBKDF2-HMAC-SHA-512, RFC 8018)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, PBKDF2-SHA512, PBKDF2-SHA256, 1.2-B, moriarty2017rfc8018-pkcs5]
---

# 论文复现指南：PKCS #5: Password-Based Cryptography Specification Version 2.1 (PBKDF2-HMAC-SHA-512, RFC 8018)（2017）

## 1. 论文信息与边界声明
- **论文**：Kathleen Moriarty, Burt Kaliski, Andreas Rusch, *"PKCS #5: Password-Based Cryptography Specification Version 2.1 (PBKDF2-HMAC-SHA-512, RFC 8018)"*（IETF RFC 8018，2017；库内 slug `moriarty2017rfc8018-pkcs5`）。
- **原始链接**：https://datatracker.ietf.org/doc/html/rfc8018
- **关联算法**：`pbkdf2-sha512`, `pbkdf2-sha256`｜分类：`1.2-B`。
- **严格边界**：Cross-verifies PBKDF2-HMAC-SHA-512 bit-for-bit against hashlib.pbkdf2_hmac.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch22.py::repro_moriarty2017rfc8018_pkcs5`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper moriarty2017rfc8018-pkcs5`）。
- **实测核心指标**：
  - `paper_slug`: `moriarty2017rfc8018-pkcs5`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `RFC 8018 PBKDF2-HMAC-SHA-512 c=1,2 bit-exact vs hashlib verified`
  - `metrics`: `{'dk_bits': 512}`

## 4. 复现注意事项与易错陷阱
- PBKDF2-HMAC-SHA-512 (RFC 8018 / BIP-39) 为 64 位原生计算密集型拉伸函数而非内存硬函数，须配合高迭代次数（如 >= 210,000 次或 BIP-39 2048 次）与唯一随机盐值。
- PBKDF2-HMAC-SHA-256 (RFC 8018 / SP 800-132) 非内存硬（易受 GPU/ASIC 并行爆破），部署时应搭配 >=128-bit 随机盐值与高迭代次数 c，且派生长度超过 32B 会倍增攻击者与防御者不对称成本。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper moriarty2017rfc8018-pkcs5
symagent repro-paper moriarty2017rfc8018-pkcs5 --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch22.py`、`src/symagent/analysis/paper_repro_suite.py`

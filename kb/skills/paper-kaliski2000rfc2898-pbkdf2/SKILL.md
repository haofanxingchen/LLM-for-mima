---
name: paper-kaliski2000rfc2898-pbkdf2
description: "Paper reproduction playbook for Burt Kaliski (2000, kaliski2000rfc2898-pbkdf2) - PKCS #5: Password-Based Cryptography Specification Version 2.0 (PBKDF2 / RFC 2898)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, PBKDF2-SHA256, 1.3-K, kaliski2000rfc2898-pbkdf2]
---

# 论文复现指南：PKCS #5: Password-Based Cryptography Specification Version 2.0 (PBKDF2 / RFC 2898)（2000）

## 1. 论文信息与边界声明
- **论文**：Burt Kaliski, *"PKCS #5: Password-Based Cryptography Specification Version 2.0 (PBKDF2 / RFC 2898)"*（IETF RFC 2898 / RFC 8018，2000；库内 slug `kaliski2000rfc2898-pbkdf2`）。
- **原始链接**：https://datatracker.ietf.org/doc/html/rfc2898
- **关联算法**：`pbkdf2-sha256`｜分类：`1.3-K`。
- **严格边界**：Cross-verifies pure-Python PBKDF2-HMAC-SHA-256 single- and multi-block derivation against Python hashlib.pbkdf2_hmac.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Defines PBKDF2 using iterated pseudorandom function chains (HMAC-SHA-1/SHA-256) with salt and iteration count c to slow password brute force.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch21.py::repro_kaliski2000rfc2898_pbkdf2`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper kaliski2000rfc2898-pbkdf2`）。
- **实测核心指标**：
  - `c1_32b_match`: `True`
  - `c2_40b_multiblock_match`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- PBKDF2-HMAC-SHA-256 (RFC 8018 / SP 800-132) 非内存硬（易受 GPU/ASIC 并行爆破），部署时应搭配 >=128-bit 随机盐值与高迭代次数 c，且派生长度超过 32B 会倍增攻击者与防御者不对称成本。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper kaliski2000rfc2898-pbkdf2
symagent repro-paper kaliski2000rfc2898-pbkdf2 --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch21.py`、`src/symagent/analysis/paper_repro_suite.py`

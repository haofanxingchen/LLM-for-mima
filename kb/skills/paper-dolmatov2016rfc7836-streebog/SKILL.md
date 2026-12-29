---
name: paper-dolmatov2016rfc7836-streebog
description: "Paper reproduction playbook for Vasily Dolmatov, Alexey Degtyarev (2016, dolmatov2016rfc7836-streebog) - Guidelines for the Cryptographic Algorithms to Accompany the Usage of Standards GOST R 34.10-2012 and GOST R 34.11-2012"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, HMAC-STREEBOG, STREEBOG, gost-mac-kdf-verification, dolmatov2016rfc7836-streebog]
---

# 论文复现指南：Guidelines for the Cryptographic Algorithms to Accompany the Usage of Standards GOST R 34.10-2012 and GOST R 34.11-2012（2016）

## 1. 论文信息与边界声明
- **论文**：Vasily Dolmatov, Alexey Degtyarev, *"Guidelines for the Cryptographic Algorithms to Accompany the Usage of Standards GOST R 34.10-2012 and GOST R 34.11-2012"*（IETF RFC 7836，2016；库内 slug `dolmatov2016rfc7836-streebog`）。
- **原始链接**：https://www.rfc-editor.org/rfc/rfc7836
- **关联算法**：`hmac-streebog`, `streebog`｜分类：`gost-mac-kdf-verification`。
- **严格边界**：交叉校验 RFC 7836 HMAC-Streebog-256/512、HMAC-BLAKE2b（stdlib 逐比特一致）及 PBKDF2-SHA3-256/512。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Specifies HMAC-Streebog-256/512, PBKDF2-HMAC-Streebog, and KDF_GOSTR3411_2012_256 accompanying GOST R 34.11-2012 (Streebog) for TLS and CMS interoperability.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch30.py::_repro_dolmatov2016rfc7836_streebog`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.057s`（命令：`symagent repro-paper dolmatov2016rfc7836-streebog`）。
- **实测核心指标**：
  - `verified`: `True`
  - `hmac_streebog256_hex_prefix`: `ee6c1c3ff4805d62`
  - `hmac_streebog512_hex_prefix`: `861f81eed76729ee`
  - `hmac_blake2b_stdlib_exact`: `True`
  - `pbkdf2_sha3_256_512_hashlib_exact`: `True`

## 4. 复现注意事项与易错陷阱
- IETF RFC 7836 HMAC-Streebog-256/512 底层块长为 64 字节（对应 Streebog 512-bit 压缩块），超长密钥先经 Streebog 压缩再零填充至 64B。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper dolmatov2016rfc7836-streebog
symagent repro-paper dolmatov2016rfc7836-streebog --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch30.py`、`src/symagent/analysis/paper_repro_suite.py`

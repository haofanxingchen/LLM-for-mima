---
name: paper-kelly2005rfc4231-hmac384
description: "Paper reproduction playbook for Scott Kelly (2005, kelly2005rfc4231-hmac384) - Identifiers and Test Vectors for HMAC-SHA-224, HMAC-SHA-256, HMAC-SHA-384, and HMAC-SHA-512 (RFC 4231)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, HMAC-SHA384, HMAC-SHA256, HMAC-SHA512, mac-hmac, kelly2005rfc4231-hmac384]
---

# 论文复现指南：Identifiers and Test Vectors for HMAC-SHA-224, HMAC-SHA-256, HMAC-SHA-384, and HMAC-SHA-512 (RFC 4231)（2005）

## 1. 论文信息与边界声明
- **论文**：Scott Kelly, *"Identifiers and Test Vectors for HMAC-SHA-224, HMAC-SHA-256, HMAC-SHA-384, and HMAC-SHA-512 (RFC 4231)"*（IETF RFC 4231，2005；库内 slug `kelly2005rfc4231-hmac384`）。
- **原始链接**：https://datatracker.ietf.org/doc/html/rfc4231
- **关联算法**：`hmac-sha384`, `hmac-sha256`, `hmac-sha512`｜分类：`mac-hmac`。
- **严格边界**：Bit-exact IETF RFC 4231 HMAC-SHA-384 TC1 verification.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch25.py::repro_kelly2005rfc4231_hmac384`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper kelly2005rfc4231-hmac384`）。
- **实测核心指标**：
  - `paper_slug`: `kelly2005rfc4231-hmac384`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `IETF RFC 4231 Official HMAC-SHA-384 TC1 verified bit-exact`
  - `metrics`: `{'tc1_prefix': 'afd03944d8489562'}`

## 4. 复现注意事项与易错陷阱
- HMAC-SHA-384 (RFC 4231) 块长 B=128 字节（非 SHA-256 的 64B），超长密钥经 SHA-384 压缩至 48B 后零填充至 128B。
- HMAC-SHA-512 块长 B=128 字节（非 SHA-256 的 64 字节）；密钥长度超 128 字节须先经 SHA-512 压缩再零填充至 128 字节，内外填充常数仍为 0x36/0x5c。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper kelly2005rfc4231-hmac384
symagent repro-paper kelly2005rfc4231-hmac384 --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch25.py`、`src/symagent/analysis/paper_repro_suite.py`

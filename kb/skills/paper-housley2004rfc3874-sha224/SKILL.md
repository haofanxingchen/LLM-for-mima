---
name: paper-housley2004rfc3874-sha224
description: "Paper reproduction playbook for Russell Housley (2004, housley2004rfc3874-sha224) - A 224-Bit One-Way Hash Function: SHA-224 (IETF RFC 3874 / FIPS 180-4)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SHA224, SHA256, hash-arx, housley2004rfc3874-sha224]
---

# 论文复现指南：A 224-Bit One-Way Hash Function: SHA-224 (IETF RFC 3874 / FIPS 180-4)（2004）

## 1. 论文信息与边界声明
- **论文**：Russell Housley, *"A 224-Bit One-Way Hash Function: SHA-224 (IETF RFC 3874 / FIPS 180-4)"*（IETF RFC 3874，2004；库内 slug `housley2004rfc3874-sha224`）。
- **原始链接**：https://datatracker.ietf.org/doc/html/rfc3874
- **关联算法**：`sha224`, `sha256`｜分类：`hash-arx`。
- **严格边界**：RFC 3874 / FIPS 180-4 SHA-224 official vectors

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch26.py::repro_housley2004rfc3874_sha224`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper housley2004rfc3874-sha224`）。
- **实测核心指标**：
  - `paper_slug`: `housley2004rfc3874-sha224`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `RFC 3874 / FIPS 180-4 SHA-224 official empty and 'abc' vectors verified bit-exact`
  - `metrics`: `{'abc': '23097d223405d822...'}`

## 4. 复现注意事项与易错陷阱
- SHA-224 (FIPS 180-4 / RFC 3874) 虽复用 SHA-256 压缩核心但使用素数 23..53 平方根独立 IV 并截断末字 H7，不能通过直接截断 SHA-256 输出得到。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper housley2004rfc3874-sha224
symagent repro-paper housley2004rfc3874-sha224 --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch26.py`、`src/symagent/analysis/paper_repro_suite.py`

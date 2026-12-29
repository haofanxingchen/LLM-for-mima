---
name: paper-keromytis2000rfc2857-ripemd160
description: "Paper reproduction playbook for Angelos D. Keromytis, Niels Provos (2000, keromytis2000rfc2857-ripemd160) - The Use of HMAC-RIPEMD-160-96 within ESP and AH (IETF RFC 2857)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, HMAC-RIPEMD160, mac-standard, keromytis2000rfc2857-ripemd160]
---

# 论文复现指南：The Use of HMAC-RIPEMD-160-96 within ESP and AH (IETF RFC 2857)（2000）

## 1. 论文信息与边界声明
- **论文**：Angelos D. Keromytis, Niels Provos, *"The Use of HMAC-RIPEMD-160-96 within ESP and AH (IETF RFC 2857)"*（IETF RFC 2857，2000；库内 slug `keromytis2000rfc2857-ripemd160`）。
- **原始链接**：https://www.rfc-editor.org/rfc/rfc2857
- **关联算法**：`hmac-ripemd160`｜分类：`mac-standard`。
- **严格边界**：逐比特核验 IPsec RFC 2857 HMAC-RIPEMD-160-96 首 12 字节截断认证标签。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Standardizes 96-bit truncated HMAC-RIPEMD-160 for IPsec ESP/AH packet authentication and analyzes key-length and truncation bounds.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch27.py::repro_keromytis2000rfc2857_ripemd160`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper keromytis2000rfc2857-ripemd160`）。
- **实测核心指标**：
  - `paper_slug`: `keromytis2000rfc2857-ripemd160`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `IETF RFC 2857 HMAC-RIPEMD-160-96 IPsec ESP/AH truncation verified bit-exact`
  - `metrics`: `{'trunc96_hex': '24cb4bd67d20fc1a5d2ed773', 'trunc_bits': 96}`

## 4. 复现注意事项与易错陷阱
- RFC 2286 / RFC 2857 HMAC-RIPEMD160 块长 B=64 字节、完整标签 20 字节（IPsec ESP/AH 常截断至 96-bit），底层 80 步双分支并行 RIPEMD-160 与单分支 MD4/SHA-1 结构截然不同。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper keromytis2000rfc2857-ripemd160
symagent repro-paper keromytis2000rfc2857-ripemd160 --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch27.py`、`src/symagent/analysis/paper_repro_suite.py`

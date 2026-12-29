---
name: paper-kapp1998rfc2286-hmac-ripemd160
description: "Paper reproduction playbook for Jan Kapp (1998, kapp1998rfc2286-hmac-ripemd160) - Test Cases for HMAC-RIPEMD160 and HMAC-RIPEMD128 (IETF RFC 2286)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, HMAC-RIPEMD160, RIPEMD160, mac-standard, kapp1998rfc2286-hmac-ripemd160]
---

# 论文复现指南：Test Cases for HMAC-RIPEMD160 and HMAC-RIPEMD128 (IETF RFC 2286)（1998）

## 1. 论文信息与边界声明
- **论文**：Jan Kapp, *"Test Cases for HMAC-RIPEMD160 and HMAC-RIPEMD128 (IETF RFC 2286)"*（IETF RFC 2286，1998；库内 slug `kapp1998rfc2286-hmac-ripemd160`）。
- **原始链接**：https://www.rfc-editor.org/rfc/rfc2286
- **关联算法**：`hmac-ripemd160`, `ripemd160`｜分类：`mac-standard`。
- **严格边界**：逐比特核验 IETF RFC 2286 HMAC-RIPEMD160 Test Cases 1 & 2 官方标准向量。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Publishes the canonical IETF test vectors and implementation specification for HMAC-RIPEMD160 and HMAC-RIPEMD128 over 64-byte hash blocks.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch27.py::repro_kapp1998rfc2286_hmac_ripemd160`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.003s`（命令：`symagent repro-paper kapp1998rfc2286-hmac-ripemd160`）。
- **实测核心指标**：
  - `paper_slug`: `kapp1998rfc2286-hmac-ripemd160`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `IETF RFC 2286 HMAC-RIPEMD160 Test Cases 1 & 2 verified bit-exact`
  - `metrics`: `{'tc1_hex': '24cb4bd67d20fc1a5d2ed7732dcc39377f0a5668', 'tc2_hex': 'dda6c0213a485a9e24f4742064a7f033b43c4069'}`

## 4. 复现注意事项与易错陷阱
- RFC 2286 / RFC 2857 HMAC-RIPEMD160 块长 B=64 字节、完整标签 20 字节（IPsec ESP/AH 常截断至 96-bit），底层 80 步双分支并行 RIPEMD-160 与单分支 MD4/SHA-1 结构截然不同。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper kapp1998rfc2286-hmac-ripemd160
symagent repro-paper kapp1998rfc2286-hmac-ripemd160 --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch27.py`、`src/symagent/analysis/paper_repro_suite.py`

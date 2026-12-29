---
name: paper-gueron2019rfc8452-polyval
description: "Paper reproduction playbook for Shay Gueron, Adam Langley, Yehuda Lindell (2019, gueron2019rfc8452-polyval) - AES-GCM-SIV: Nonce Misuse-Resistant Authenticated Encryption and POLYVAL Specification (RFC 8452)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, POLYVAL, AES-GCM-SIV, mac-mode, gueron2019rfc8452-polyval]
---

# 论文复现指南：AES-GCM-SIV: Nonce Misuse-Resistant Authenticated Encryption and POLYVAL Specification (RFC 8452)（2019）

## 1. 论文信息与边界声明
- **论文**：Shay Gueron, Adam Langley, Yehuda Lindell, *"AES-GCM-SIV: Nonce Misuse-Resistant Authenticated Encryption and POLYVAL Specification (RFC 8452)"*（IETF RFC 8452，2019；库内 slug `gueron2019rfc8452-polyval`）。
- **原始链接**：https://datatracker.ietf.org/doc/html/rfc8452#section-3
- **关联算法**：`polyval`, `aes-gcm-siv`｜分类：`mac-mode`。
- **严格边界**：RFC 8452 Appendix A POLYVAL exact vector

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch26.py::repro_gueron2019rfc8452_polyval`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper gueron2019rfc8452-polyval`）。
- **实测核心指标**：
  - `paper_slug`: `gueron2019rfc8452-polyval`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `RFC 8452 Appendix A POLYVAL GF(2^128) universal hash verified bit-exact`
  - `metrics`: `{'polyval_hex': 'f7a3b47b846119fae5b7866cf5e5b77e'}`

## 4. 复现注意事项与易错陷阱
- POLYVAL (RFC 8452 §3) 使用小端序多项式 x^128+x^127+x^126+x^121+1 并与 GHASH 存在 byteReverse(GHASH(mulX(rev(H)), rev(X))) 代数同构，切勿直接套用大端 GHASH 乘法而不反转字节序。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper gueron2019rfc8452-polyval
symagent repro-paper gueron2019rfc8452-polyval --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch26.py`、`src/symagent/analysis/paper_repro_suite.py`

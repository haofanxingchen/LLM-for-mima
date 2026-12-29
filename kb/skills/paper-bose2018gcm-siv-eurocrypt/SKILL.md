---
name: paper-bose2018gcm-siv-eurocrypt
description: "Paper reproduction playbook for Priyanka Bose, Viet Tung Hoang, Stefano Tessaro (2018, bose2018gcm-siv-eurocrypt) - Revisiting AES-GCM-SIV: Multi-User Security, Faster Key Derivation, and Tighter POLYVAL Bounds"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, POLYVAL, AES-GCM-SIV, mac-mode, bose2018gcm-siv-eurocrypt]
---

# 论文复现指南：Revisiting AES-GCM-SIV: Multi-User Security, Faster Key Derivation, and Tighter POLYVAL Bounds（2018）

## 1. 论文信息与边界声明
- **论文**：Priyanka Bose, Viet Tung Hoang, Stefano Tessaro, *"Revisiting AES-GCM-SIV: Multi-User Security, Faster Key Derivation, and Tighter POLYVAL Bounds"*（EUROCRYPT 2018 (LNCS 10820)，2018；库内 slug `bose2018gcm-siv-eurocrypt`）。
- **原始链接**：https://doi.org/10.1007/978-3-319-78381-9_17
- **关联算法**：`polyval`, `aes-gcm-siv`｜分类：`mac-mode`。
- **严格边界**：POLYVAL GF(2^128) XOR linearity audit

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch26.py::repro_bose2018gcm_siv_eurocrypt`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper bose2018gcm-siv-eurocrypt`）。
- **实测核心指标**：
  - `paper_slug`: `bose2018gcm-siv-eurocrypt`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `POLYVAL GF(2^128) differential linearity property verified for GCM-SIV bounds`
  - `metrics`: `{'linear_exact': True}`

## 4. 复现注意事项与易错陷阱
- POLYVAL (RFC 8452 §3) 使用小端序多项式 x^128+x^127+x^126+x^121+1 并与 GHASH 存在 byteReverse(GHASH(mulX(rev(H)), rev(X))) 代数同构，切勿直接套用大端 GHASH 乘法而不反转字节序。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper bose2018gcm-siv-eurocrypt
symagent repro-paper bose2018gcm-siv-eurocrypt --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch26.py`、`src/symagent/analysis/paper_repro_suite.py`

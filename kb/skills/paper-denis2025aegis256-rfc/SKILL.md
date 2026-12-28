---
name: paper-denis2025aegis256-rfc
description: "Paper reproduction playbook for Frank Denis, Samuel Lucas (2025, denis2025aegis256-rfc) - The AEGIS Family of Authenticated Encryption Algorithms (AEGIS-256 Specification)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AEGIS-256, AEGIS, aead-aes-round, denis2025aegis256-rfc]
---

# 论文复现指南：The AEGIS Family of Authenticated Encryption Algorithms (AEGIS-256 Specification)（2025）

## 1. 论文信息与边界声明
- **论文**：Frank Denis, Samuel Lucas, *"The AEGIS Family of Authenticated Encryption Algorithms (AEGIS-256 Specification)"*（IETF CFRG draft-irtf-cfrg-aegis-aead / RFC 10032，2025；库内 slug `denis2025aegis256-rfc`）。
- **原始链接**：https://datatracker.ietf.org/doc/draft-irtf-cfrg-aegis-aead
- **关联算法**：`aegis-256`, `aegis`｜分类：`aead-aes-round`。
- **严格边界**：Exact AEGIS-256 256-bit tag and TV3 with AAD verification.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch24.py::repro_denis2025aegis256_rfc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.002s`（命令：`symagent repro-paper denis2025aegis256-rfc`）。
- **实测核心指标**：
  - `paper_slug`: `denis2025aegis256-rfc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `IETF RFC 10032 AEGIS-256 256-bit tag & TV3 with AAD verified bit-exact`
  - `metrics`: `{'tag256_prefix': '1181a1d18091082b', 'tv3_tag': '8d86f91ee606e9ff26a01b64ccbdd91d'}`

## 4. 复现注意事项与易错陷阱
- AEGIS-256 (RFC 10032) 维护 6×128-bit 状态（非 AEGIS-128L 的 8 状态），初始化循环 16 拍并支持 128-bit 与 256-bit 双标签，存在 2^178 级线性密流偏差但严禁重复使用 256-bit Nonce。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper denis2025aegis256-rfc
symagent repro-paper denis2025aegis256-rfc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch24.py`、`src/symagent/analysis/paper_repro_suite.py`

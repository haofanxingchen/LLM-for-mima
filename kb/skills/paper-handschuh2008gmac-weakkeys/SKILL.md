---
name: paper-handschuh2008gmac-weakkeys
description: "Paper reproduction playbook for Helena Handschuh, Bart Preneel (2008, handschuh2008gmac-weakkeys) - Key-Recovery Attacks on Universal Hash Function Based MAC Algorithms (GMAC Weak Keys)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SM4-GMAC, AES-GMAC, GHASH, mac-ghash-forgery, handschuh2008gmac-weakkeys]
---

# 论文复现指南：Key-Recovery Attacks on Universal Hash Function Based MAC Algorithms (GMAC Weak Keys)（2008）

## 1. 论文信息与边界声明
- **论文**：Helena Handschuh, Bart Preneel, *"Key-Recovery Attacks on Universal Hash Function Based MAC Algorithms (GMAC Weak Keys)"*（CRYPTO 2008 (LNCS 5157)，2008；库内 slug `handschuh2008gmac-weakkeys`）。
- **原始链接**：https://doi.org/10.1007/978-3-540-85174-5_9
- **关联算法**：`sm4-gmac`, `aes-gmac`, `ghash`｜分类：`mac-ghash-forgery`。
- **严格边界**：Live SM4-GMAC nonce-reuse GHASH linear cancellation demonstration.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch24.py::repro_handschuh2008gmac_weakkeys`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper handschuh2008gmac-weakkeys`）。
- **实测核心指标**：
  - `paper_slug`: `handschuh2008gmac-weakkeys`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `SM4-GMAC nonce-reuse GHASH polynomial cancellation identity verified live`
  - `metrics`: `{'nonce_reuse_xor_cancels': True}`

## 4. 复现注意事项与易错陷阱
- SM4-GMAC (RFC 8998 / SP 800-38D) 为空明文 SM4-GCM，严禁在同一密钥下复用 96-bit Nonce（否则 T(A1)^T(A2)=GHASH_H(A1)^GHASH_H(A2) 暴露 H 并导致任意伪造）。
- AES-GMAC (SP 800-38D / RFC 4543) 本质为明文为空的 AES-GCM，严格要求 Nonce 全局唯一（重用即遭 Joux 2006 GF(2^128) 多项式求根恢复 H 并任意伪造），且截短标签会显著放大弱子群风险。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper handschuh2008gmac-weakkeys
symagent repro-paper handschuh2008gmac-weakkeys --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch24.py`、`src/symagent/analysis/paper_repro_suite.py`

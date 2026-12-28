---
name: paper-bellare1994cbcmac-crypto
description: "Paper reproduction playbook for Mihir Bellare, Joe Kilian, Phillip Rogaway (1994, bellare1994cbcmac-crypto) - The Security of Cipher Block Chaining (Foundational Proof of Fixed-Length CBC-MAC)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES-CBC-MAC, AES-CMAC, 1.2-B, bellare1994cbcmac-crypto]
---

# 论文复现指南：The Security of Cipher Block Chaining (Foundational Proof of Fixed-Length CBC-MAC)（1994）

## 1. 论文信息与边界声明
- **论文**：Mihir Bellare, Joe Kilian, Phillip Rogaway, *"The Security of Cipher Block Chaining (Foundational Proof of Fixed-Length CBC-MAC)"*（CRYPTO 1994 (LNCS 839)，1994；库内 slug `bellare1994cbcmac-crypto`）。
- **原始链接**：https://doi.org/10.1007/3-540-48658-5_32
- **关联算法**：`aes-cbc-mac`, `aes-cmac`｜分类：`1.2-B`。
- **严格边界**：Live 2-query variable-length splice forgery T(M1 || (M2 ^ T1)) == T2 on raw AES-CBC-MAC.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch23.py::repro_bellare1994cbcmac_crypto`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper bellare1994cbcmac-crypto`）。
- **实测核心指标**：
  - `paper_slug`: `bellare1994cbcmac-crypto`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Live 2-query raw CBC-MAC splice forgery T(M1||(M2^T1))=T2 reproduced`
  - `metrics`: `{'queries_used': 2, 'forgery_exact': True}`

## 4. 复现注意事项与易错陷阱
- 原始单密钥 CBC-MAC 仅对定长消息安全，变长消息存在 2 次查询拼接伪造 T(M1||(M2^T(M1)))=T(M2)；变长消息必须使用双密钥末步加密 ECBC-MAC (ISO 9797-1 Alg. 2) 或单密钥 CMAC。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper bellare1994cbcmac-crypto
symagent repro-paper bellare1994cbcmac-crypto --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch23.py`、`src/symagent/analysis/paper_repro_suite.py`

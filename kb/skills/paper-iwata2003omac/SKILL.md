---
name: paper-iwata2003omac
description: "Paper reproduction playbook for Tetsu Iwata, Kaoru Kurosawa (2003, iwata2003omac) - OMAC: One-Key CBC MAC"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES-CMAC, AES, 1.1-K, iwata2003omac]
---

# 论文复现指南：OMAC: One-Key CBC MAC（2003）

## 1. 论文信息与边界声明
- **论文**：Tetsu Iwata, Kaoru Kurosawa, *"OMAC: One-Key CBC MAC"*（FSE 2003, LNCS 2887, pp. 129-153，2003；库内 slug `iwata2003omac`）。
- **原始链接**：https://doi.org/10.1007/978-3-540-39887-5_11
- **关联算法**：`aes-cmac`, `aes`｜分类：`1.1-K`。
- **严格边界**：Verifies RFC 4493 AES-CMAC vectors, GF(2^128) K1/K2 doubling, and blocking of naive CBC-MAC splice forgery.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Introduces One-Key CBC MAC (OMAC1), standardized as NIST SP 800-38B / RFC 4493 AES-CMAC. Eliminates variable-length CBC-MAC forgery using GF(2^128) subkey doubling K1, K2 derived from E_K(0^n) with a tight birthday-bound security proof.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch19.py::repro_iwata2003omac`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.002s`（命令：`symagent repro-paper iwata2003omac`）。
- **实测核心指标**：
  - `k1_hex`: `fbeed618357133667c85e08f7236a8de`
  - `k2_hex`: `f7ddac306ae266ccf90bc11ee46d513b`
  - `rfc4493_empty_ok`: `True`
  - `rfc4493_16b_ok`: `True`
  - `naive_cbcmac_splice_blocked`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper iwata2003omac
symagent repro-paper iwata2003omac --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch19.py`、`src/symagent/analysis/paper_repro_suite.py`

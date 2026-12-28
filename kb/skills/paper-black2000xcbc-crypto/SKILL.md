---
name: paper-black2000xcbc-crypto
description: "Paper reproduction playbook for John Black, Phillip Rogaway (2000, black2000xcbc-crypto) - CBC MACs for Arbitrary-Length Messages: The Three-Key Constructions (XCBC / TMAC)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES-CBC-MAC, AES-CMAC, SM4-CMAC, 1.2-B, black2000xcbc-crypto]
---

# 论文复现指南：CBC MACs for Arbitrary-Length Messages: The Three-Key Constructions (XCBC / TMAC)（2000）

## 1. 论文信息与边界声明
- **论文**：John Black, Phillip Rogaway, *"CBC MACs for Arbitrary-Length Messages: The Three-Key Constructions (XCBC / TMAC)"*（CRYPTO 2000 (LNCS 1880)，2000；库内 slug `black2000xcbc-crypto`）。
- **原始链接**：https://doi.org/10.1007/3-540-44598-6_12
- **关联算法**：`aes-cbc-mac`, `aes-cmac`, `sm4-cmac`｜分类：`1.2-B`。
- **严格边界**：Cross-verifies single-key CMAC vs dual-key ECBC-MAC arbitrary-length tag separation.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch23.py::repro_black2000xcbc_crypto`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper black2000xcbc-crypto`）。
- **实测核心指标**：
  - `paper_slug`: `black2000xcbc-crypto`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Single-key CMAC vs dual-key ECBC-MAC arbitrary-length domain separation verified`
  - `metrics`: `{'tag_bits': 128}`

## 4. 复现注意事项与易错陷阱
- 原始单密钥 CBC-MAC 仅对定长消息安全，变长消息存在 2 次查询拼接伪造 T(M1||(M2^T(M1)))=T(M2)；变长消息必须使用双密钥末步加密 ECBC-MAC (ISO 9797-1 Alg. 2) 或单密钥 CMAC。
- SM4-CMAC (GB/T 15852.1 / SP 800-38B) 须严格区分整块（异或 K1）与非整块/空串（10* 填充后异或 K2），GF(2^128) 倍乘常数为 0x87 且不可复用明文加密密钥直接充当裸 CBC-MAC。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper black2000xcbc-crypto
symagent repro-paper black2000xcbc-crypto --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch23.py`、`src/symagent/analysis/paper_repro_suite.py`

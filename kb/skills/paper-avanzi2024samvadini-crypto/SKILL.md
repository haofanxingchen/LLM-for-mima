---
name: paper-avanzi2024samvadini-crypto
description: "Paper reproduction playbook for Roberto Avanzi, Avik Chakraborti, Bishwajit Chakraborty, Eik List (2024, avanzi2024samvadini-crypto) - Samvadini-AEAD: An Efficient, Robust, and Fully Committing AEAD Mode for Large Block Ciphers"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, RIJNDAEL-256, AES-256-OCB, AES-256-GCM, wide-block-aead, avanzi2024samvadini-crypto]
---

# 论文复现指南：Samvadini-AEAD: An Efficient, Robust, and Fully Committing AEAD Mode for Large Block Ciphers（2024）

## 1. 论文信息与边界声明
- **论文**：Roberto Avanzi, Avik Chakraborti, Bishwajit Chakraborty, Eik List, *"Samvadini-AEAD: An Efficient, Robust, and Fully Committing AEAD Mode for Large Block Ciphers"*（CRYPTO 2024，2024；库内 slug `avanzi2024samvadini-crypto`）。
- **原始链接**：https://doi.org/10.1007/978-3-031-68385-5_10
- **关联算法**：`rijndael-256`, `aes-256-ocb`, `aes-256-gcm`｜分类：`wide-block-aead`。
- **严格边界**：实测 256-bit 宽分组 Rijndael-256 单比特翻转雪崩与严格可逆性（Samvadini-AEAD 底层宽块）。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Designs Samvadini-AEAD, a high-speed nonce-misuse-tolerant and fully context-committing authenticated encryption mode specifically tailored for 256-bit and wider block ciphers.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch32.py::_repro_avanzi2024samvadini`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.006s`（命令：`symagent repro-paper avanzi2024samvadini-crypto`）。
- **实测核心指标**：
  - `verified`: `True`
  - `rijndael256_1bit_hd`: `121`

## 4. 复现注意事项与易错陷阱
- Daemen-Rijmen 256-bit 分组 / 256-bit 密钥 14 轮 Rijndael-256 的 ShiftRows 偏移为 (0,1,3,4)（非 AES-128 的 (0,1,2,3)），将分组生日界由 2^64 推高至 2^128，但非 NIST FIPS 197 标准。
- IETF RFC 7253 AES-256-OCB3 彻底免疫 CRYPTO 2019 OCB2 伪造，但标准形式不提供强上下文承诺，且单密钥下必须保证 Nonce 唯一。
- NIST SP 800-38D AES-256-GCM 虽具后量子 Level 5 密钥强度，但仍严格要求 96-bit IV 全局唯一，重用一次即可通过 Joux GHASH 多项式求根任意伪造标签。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper avanzi2024samvadini-crypto
symagent repro-paper avanzi2024samvadini-crypto --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch32.py`、`src/symagent/analysis/paper_repro_suite.py`

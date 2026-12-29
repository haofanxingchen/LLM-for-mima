---
name: paper-dworkin2010sp80038a-add
description: "Paper reproduction playbook for Morris Dworkin (2010, dworkin2010sp80038a-add) - Recommendation for Block Cipher Modes of Operation: Three Variants of Ciphertext Stealing for CBC Mode"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES-CBC-CTS, AES-CBC, mode-cryptanalysis, dworkin2010sp80038a-add]
---

# 论文复现指南：Recommendation for Block Cipher Modes of Operation: Three Variants of Ciphertext Stealing for CBC Mode（2010）

## 1. 论文信息与边界声明
- **论文**：Morris Dworkin, *"Recommendation for Block Cipher Modes of Operation: Three Variants of Ciphertext Stealing for CBC Mode"*（NIST SP 800-38A Addendum，2010；库内 slug `dworkin2010sp80038a-add`）。
- **原始链接**：https://doi.org/10.6028/NIST.SP.800-38A-Add
- **关联算法**：`aes-cbc-cts`, `aes-cbc`｜分类：`mode-cryptanalysis`。
- **严格边界**：NIST SP 800-38A Addendum CBC-CS3 multi-length zero-expansion roundtrip

## 2. 论文核心要点
- **核心摘要与技术贡献**：Standardizes three ciphertext-stealing variants for CBC mode (CBC-CS1, CBC-CS2, and Kerberos-compatible CBC-CS3) allowing exact-length encryption of arbitrary messages of at least one block without padding expansion.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch28.py::repro_dworkin2010sp80038a_add`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper dworkin2010sp80038a-add`）。
- **实测核心指标**：
  - `paper_slug`: `dworkin2010sp80038a-add`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `NIST SP 800-38A Addendum CBC-CS3 exact zero-expansion invertibility verified across 8 lengths (16..55B)`
  - `metrics`: `{'tested_lengths': [16, 17, 23, 31, 32, 33, 48, 55], 'all_roundtrip_exact': True}`

## 4. 复现注意事项与易错陷阱
- RFC 3962 / NIST SP 800-38A Addendum CBC-CS3 须严格区分整块（n>16 且 n%16==0 时仍交换末两块）与单块（n=16 退化为单块 CBC），无认证标签须外配 HMAC。
- AES-CBC (SP 800-38A) 必须使用不可预测随机 IV 且搭配 Encrypt-then-MAC；若暴露 1-bit PKCS#7 填充反馈，将在 ~2^11 次 CCA 查询内遭 Vaudenay 填充预言机全量解密。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper dworkin2010sp80038a-add
symagent repro-paper dworkin2010sp80038a-add --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch28.py`、`src/symagent/analysis/paper_repro_suite.py`

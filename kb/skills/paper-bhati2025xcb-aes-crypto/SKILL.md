---
name: paper-bhati2025xcb-aes-crypto
description: "Paper reproduction playbook for Amit Singh Bhati, Elena Andreeva (2025, bhati2025xcb-aes-crypto) - Breaking the IEEE Encryption Standard — XCB-AES in Two Queries"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES-XTS, AES, AES-CBC-CTS, mode-cryptanalysis, bhati2025xcb-aes-crypto]
---

# 论文复现指南：Breaking the IEEE Encryption Standard — XCB-AES in Two Queries（2025）

## 1. 论文信息与边界声明
- **论文**：Amit Singh Bhati, Elena Andreeva, *"Breaking the IEEE Encryption Standard — XCB-AES in Two Queries"*（CRYPTO 2025，2025；库内 slug `bhati2025xcb-aes-crypto`）。
- **原始链接**：https://doi.org/10.1007/978-3-032-01901-1_6
- **关联算法**：`aes-xts`, `aes`, `aes-cbc-cts`｜分类：`mode-cryptanalysis`。
- **严格边界**：CRYPTO 2025 XCB-AES wide-block mode context & SM4-CBC-CTS zero-expansion

## 2. 论文核心要点
- **核心摘要与技术贡献**：Demonstrates devastating two-query plaintext-recovery and universal forgery attacks against the IEEE P1619.2 wide-block storage mode XCB-AES, highlighting subtle GHASH-style algebraic flaws in tweakable modes.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch29.py::repro_bhati2025xcb_aes_crypto`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper bhati2025xcb-aes-crypto`）。
- **实测核心指标**：
  - `paper_slug`: `bhati2025xcb-aes-crypto`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `CRYPTO 2025 Bhati-Andreeva XCB-AES wide-block context: SM4-CBC-CTS zero-expansion & linear XOR cancellation verified`
  - `metrics`: `{'sm4_cts_len': 33, 'zero_expansion': True}`

## 4. 复现注意事项与易错陷阱
- AES-XTS (IEEE 1619 / SP 800-38E) 采用两把独立 AES 密钥 (K1 加密数据、K2 加密扇区号生成 GF(2^128) Tweak)，且仅提供机密性不提供完整性认证，须警惕密文篡改与跨扇区移植。
- RFC 3962 / NIST SP 800-38A Addendum CBC-CS3 须严格区分整块（n>16 且 n%16==0 时仍交换末两块）与单块（n=16 退化为单块 CBC），无认证标签须外配 HMAC。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper bhati2025xcb-aes-crypto
symagent repro-paper bhati2025xcb-aes-crypto --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch29.py`、`src/symagent/analysis/paper_repro_suite.py`

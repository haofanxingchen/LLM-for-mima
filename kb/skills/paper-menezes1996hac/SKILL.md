---
name: paper-menezes1996hac
description: "Paper reproduction playbook for Alfred J. Menezes, Paul C. van Oorschot, Scott A. Vanstone (1996, menezes1996hac) - Handbook of Applied Cryptography"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, DES, RC4, SHA1, textbook-foundations, menezes1996hac]
---

# 论文复现指南：Handbook of Applied Cryptography（1996）

## 1. 论文信息与边界声明
- **论文**：Alfred J. Menezes, Paul C. van Oorschot, Scott A. Vanstone, *"Handbook of Applied Cryptography"*（CRC Press (ISBN 0-8493-8523-7)，1996；库内 slug `menezes1996hac`）。
- **原始链接**：https://cacr.uwaterloo.ca/hac/
- **关联算法**：`des`, `rc4`, `sha1`｜分类：`textbook/foundations`。
- **严格边界**：Live KAT verification of canonical HAC block (DES), stream (RC4), and hash (SHA-1) primitives.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Comprehensive reference handbook covering symmetric block ciphers, stream ciphers, hash functions, MACs, modes of operation, and foundational cryptanalytic security definitions.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch18.py::repro_menezes1996hac`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.006s`（命令：`symagent repro-paper menezes1996hac`）。
- **实测核心指标**：
  - `hac_des_kat`: `True`
  - `hac_rc4_kat`: `True`
  - `hac_sha1_kat`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper menezes1996hac
symagent repro-paper menezes1996hac --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch18.py`、`src/symagent/analysis/paper_repro_suite.py`

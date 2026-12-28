---
name: paper-ferguson2010cryptography-engineering
description: "Paper reproduction playbook for Niels Ferguson, Bruce Schneier, Tadayoshi Kohno (2010, ferguson2010cryptography-engineering) - Cryptography Engineering: Design Principles and Practical Applications"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, THREEFISH, textbook-engineering, ferguson2010cryptography-engineering]
---

# 论文复现指南：Cryptography Engineering: Design Principles and Practical Applications（2010）

## 1. 论文信息与边界声明
- **论文**：Niels Ferguson, Bruce Schneier, Tadayoshi Kohno, *"Cryptography Engineering: Design Principles and Practical Applications"*（Wiley (ISBN 978-0-470-47424-2)，2010；库内 slug `ferguson2010cryptography-engineering`）。
- **原始链接**：https://www.schneier.com/books/cryptography-engineering/
- **关联算法**：`aes`, `threefish`｜分类：`textbook/engineering`。
- **严格边界**：Live verification of AES-128 FIPS 197 KAT and Threefish-256 72-round encrypt/decrypt engineering reference.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Practical cryptographic engineering textbook detailing block cipher modes, MACs, authenticated encryption, security margins, and implementation pitfalls for AES, SHA-2, and Skein/Threefish.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch18.py::repro_ferguson2010cryptography_engineering`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper ferguson2010cryptography-engineering`）。
- **实测核心指标**：
  - `aes128_fips197_kat`: `True`
  - `threefish256_roundtrip`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- Threefish-256/512（Skein 核心可调分组密码）纯 ARX（模 2^64 加 + 固定旋转 + 异或），72 轮每 4 轮注入一次子密钥与 Tweak；旋转攻击与相关密钥回旋镖需严格区分。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper ferguson2010cryptography-engineering
symagent repro-paper ferguson2010cryptography-engineering --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch18.py`、`src/symagent/analysis/paper_repro_suite.py`

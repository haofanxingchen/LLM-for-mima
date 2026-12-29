---
name: paper-cho2024frast-tosc
description: "Paper reproduction playbook for Mingyu Cho, Woohyuk Chung, Jincheol Ha, Jooyoung Lee, Eun-Gyeol Oh, Mincheol Son (2024, cho2024frast-tosc) - FRAST: TFHE-Friendly Cipher Based on Random S-Boxes"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, POSEIDON2, algebraic, cho2024frast-tosc]
---

# 论文复现指南：FRAST: TFHE-Friendly Cipher Based on Random S-Boxes（2024）

## 1. 论文信息与边界声明
- **论文**：Mingyu Cho, Woohyuk Chung, Jincheol Ha, Jooyoung Lee, Eun-Gyeol Oh, Mincheol Son, *"FRAST: TFHE-Friendly Cipher Based on Random S-Boxes"*（ToSC 2024(3)，2024；库内 slug `cho2024frast-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2024.i3.1-43
- **关联算法**：`aes`, `poseidon2`｜分类：`algebraic`。
- **严格边界**：ToSC 2024 FRAST SHAKE256 nonce-derived random 4-bit S-box bijection check

## 2. 论文核心要点
- **核心摘要与技术贡献**：Introduces FRAST, a transciphering stream cipher designed for TFHE programmable bootstrapping using nonce-derived random 4-bit S-boxes to minimize homomorphic evaluation latency.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch29.py::repro_cho2024frast_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.003s`（命令：`symagent repro-paper cho2024frast-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `cho2024frast-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `ToSC 2024 FRAST TFHE-friendly cipher: SHAKE256 nonce-derived random 4-bit S-box bijection & DDT verified`
  - `metrics`: `{'sbox': [6, 11, 4, 15, 8, 5, 13, 7, 3, 14, 12, 10, 1, 9, 2, 0], 'ddt': 6, 'nonlinearity': 2.0}`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper cho2024frast-tosc
symagent repro-paper cho2024frast-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch29.py`、`src/symagent/analysis/paper_repro_suite.py`

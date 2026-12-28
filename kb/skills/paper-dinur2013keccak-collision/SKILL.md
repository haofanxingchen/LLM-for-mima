---
name: paper-dinur2013keccak-collision
description: "Paper reproduction playbook for Itai Dinur, Orr Dunkelman, Adi Shamir (2013, dinur2013keccak-collision) - Collision Attacks on Up to 5 Rounds of SHA-3 Using Generalized Internal Differentials"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SHA3, rebound-keccak, dinur2013keccak-collision]
---

# 论文复现指南：Collision Attacks on Up to 5 Rounds of SHA-3 Using Generalized Internal Differentials（2013）

## 1. 论文信息与边界声明
- **论文**：Itai Dinur, Orr Dunkelman, Adi Shamir, *"Collision Attacks on Up to 5 Rounds of SHA-3 Using Generalized Internal Differentials"*（FSE 2013 (LNCS 8424, pp. 219-240)，2013；库内 slug `dinur2013keccak-collision`）。
- **原始链接**：https://doi.org/10.1007/978-3-662-43933-3_12
- **关联算法**：`sha3`｜分类：`rebound/keccak`。
- **严格边界**：Exact Keccak 5-bit chi S-box bijectivity, DU=8, and quadratic degree-2 3-bit cube zero-sum verification.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Combines target-difference algebraic connectors (analogous to rebound inbound bridges) with differential trails to compute practical 4-round and theoretical 5-round SHA-3/Keccak collisions.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch18.py::repro_dinur2013keccak_collision`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper dinur2013keccak-collision`）。
- **实测核心指标**：
  - `keccak_chi_bijective`: `True`
  - `keccak_chi_du`: `8`
  - `keccak_chi_3bit_cube_zero_sum`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper dinur2013keccak-collision
symagent repro-paper dinur2013keccak-collision --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch18.py`、`src/symagent/analysis/paper_repro_suite.py`

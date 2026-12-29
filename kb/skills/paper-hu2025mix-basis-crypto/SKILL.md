---
name: paper-hu2025mix-basis-crypto
description: "Paper reproduction playbook for Kai Hu, Chi Zhang, Chengcheng Chang, Jiashu Zhang, Meiqin Wang, Thomas Peyrin (2025, hu2025mix-basis-crypto) - Unlocking Mix-Basis Potential: Geometric Approach for Combined Attacks"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, ASCON, AES, PRESENT, integral, hu2025mix-basis-crypto]
---

# 论文复现指南：Unlocking Mix-Basis Potential: Geometric Approach for Combined Attacks（2025）

## 1. 论文信息与边界声明
- **论文**：Kai Hu, Chi Zhang, Chengcheng Chang, Jiashu Zhang, Meiqin Wang, Thomas Peyrin, *"Unlocking Mix-Basis Potential: Geometric Approach for Combined Attacks"*（CRYPTO 2025，2025；库内 slug `hu2025mix-basis-crypto`）。
- **原始链接**：https://doi.org/10.1007/978-3-032-01901-1_10
- **关联算法**：`ascon`, `aes`, `present`｜分类：`integral`。
- **严格边界**：CRYPTO 2025 Mix-Basis ANF degree & Walsh-Hadamard Parseval duality

## 2. 论文核心要点
- **核心摘要与技术贡献**：Unifies mixed-basis representations through a geometric framework connecting monomial prediction, correlation matrices, and higher-order differential-linear cryptanalysis across SPN and sponge permutations.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch29.py::repro_hu2025mix_basis_crypto`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper hu2025mix-basis-crypto`）。
- **实测核心指标**：
  - `paper_slug`: `hu2025mix-basis-crypto`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `CRYPTO 2025 Hu et al. Mix-Basis duality: PRESENT S-box exact ANF coord degrees [2,3,3,3] & Walsh Parseval sum=256 verified`
  - `metrics`: `{'coord_degrees': [2, 3, 3, 3], 'anf_degree': 3, 'walsh_parseval_sum': 256}`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper hu2025mix-basis-crypto
symagent repro-paper hu2025mix-basis-crypto --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch29.py`、`src/symagent/analysis/paper_repro_suite.py`

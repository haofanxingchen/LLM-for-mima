---
name: paper-roy2023arion-ccs
description: "Paper reproduction playbook for Arnab Roy, Matthias Johann Steiner, Stefano Trevisani (2023, roy2023arion-ccs) - Arion: Arithmetization-Oriented Permutation and Hashing from Generalized Triangular Dynamical Systems"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, ARION, 1.3-F, roy2023arion-ccs]
---

# 论文复现指南：Arion: Arithmetization-Oriented Permutation and Hashing from Generalized Triangular Dynamical Systems（2023）

## 1. 论文信息与边界声明
- **论文**：Arnab Roy, Matthias Johann Steiner, Stefano Trevisani, *"Arion: Arithmetization-Oriented Permutation and Hashing from Generalized Triangular Dynamical Systems"*（ACM CCS 2023，2023；库内 slug `roy2023arion-ccs`）。
- **原始链接**：https://doi.org/10.1145/3576915.3623121
- **关联算法**：`arion`｜分类：`1.3-F`。
- **严格边界**：Verifies exact bijectivity of Arion 6-round Goldilocks GTDS permutation and 256-bit ArionHash sponge avalanche.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Introduces the Generalized Triangular Dynamical System (GTDS) family Arion and ArionHash combining a single inverse power map x^{1/d2} with triangular quadratic irreducible polynomials and circulant MDS diffusion.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch21.py::repro_roy2023arion_ccs`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper roy2023arion-ccs`）。
- **实测核心指标**：
  - `gtds_bijective_roundtrip`: `True`
  - `hash_256b_avalanche`: `124`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- Arion / ArionHash (CCS 2023) 的广义三角动力系统（GTDS）须保证二次多项式 g_i(sigma) 在素域 F_p 上无根（不可约，例如利用 Goldilocks 二次非剩余 7），且末分支逆幂指数 d2 须与 p-1 互素方可确保置换严格双射。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper roy2023arion-ccs
symagent repro-paper roy2023arion-ccs --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch21.py`、`src/symagent/analysis/paper_repro_suite.py`

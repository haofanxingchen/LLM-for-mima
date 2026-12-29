---
name: paper-bariant2025resultant-crypto
description: "Paper reproduction playbook for Augustin Bariant, Aurélien Boeuf, Pierre Briaud, Maël Hostettler, Morten Øygarden, Håvard Raddum (2025, bariant2025resultant-crypto) - Improved Resultant Attack Against Arithmetization-Oriented Primitives"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, POSEIDON2, ANEMOI, GRIFFIN, ARION, algebraic-zk, bariant2025resultant-crypto]
---

# 论文复现指南：Improved Resultant Attack Against Arithmetization-Oriented Primitives（2025）

## 1. 论文信息与边界声明
- **论文**：Augustin Bariant, Aurélien Boeuf, Pierre Briaud, Maël Hostettler, Morten Øygarden, Håvard Raddum, *"Improved Resultant Attack Against Arithmetization-Oriented Primitives"*（CRYPTO 2025 (LNCS 16004)，2025；库内 slug `bariant2025resultant-crypto`）。
- **原始链接**：https://doi.org/10.1007/978-3-031-97909-5_11
- **关联算法**：`poseidon2`, `anemoi`, `griffin`, `arion`｜分类：`algebraic-zk`。
- **严格边界**：CRYPTO 2025 AO resultant algebraic elimination & 7-primitive ZK matrix

## 2. 论文核心要点
- **核心摘要与技术贡献**：Accelerates bivariate resultant-based algebraic CICO solvers against arithmetization-oriented ZK hash functions (Poseidon, Poseidon2, Anemoi, Griffin) via structured Sylvester submatrix elimination.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch28.py::repro_bariant2025resultant_crypto`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.009s`（命令：`symagent repro-paper bariant2025resultant-crypto`）。
- **实测核心指标**：
  - `paper_slug`: `bariant2025resultant-crypto`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Arithmetization-oriented algebraic elimination & ZK permutation matrix (7 primitives) verified live`
  - `metrics`: `{'zk_primitives_tested': 7, 'poseidon2_sbox_deg': 7}`

## 4. 复现注意事项与易错陷阱
- Arion / ArionHash (CCS 2023) 的广义三角动力系统（GTDS）须保证二次多项式 g_i(sigma) 在素域 F_p 上无根（不可约，例如利用 Goldilocks 二次非剩余 7），且末分支逆幂指数 d2 须与 p-1 互素方可确保置换严格双射。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper bariant2025resultant-crypto
symagent repro-paper bariant2025resultant-crypto --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch28.py`、`src/symagent/analysis/paper_repro_suite.py`

---
name: paper-ao-zk-cico-poseidon-freelunch
description: Paper reproduction playbook for Arithmetization-Oriented (AO/ZK-friendly) Poseidon/Hades CICO algebraic interpolation attacks (ePrint 2019/458, FreeLunch CRYPTO 2024 ePrint 2024/347, Graeffe ePrint 2025/1916).
roles: lead, theorist, experimenter
tags: [paper-reproduction, arithmetization-oriented, Poseidon, CICO, interpolation, Groebner, FreeLunch, Graeffe, eprint-2019-458, eprint-2024-347, eprint-2025-1916]
---

# 论文复现指南：算术化友好密码（Poseidon / FreeLunch / Graeffe）的 CICO 代数插值攻击

## 1. 论文信息与边界声明
- **核心文献群**：
  - Lorenzo Grassi et al., *Poseidon: A New Hash Function for Zero-Knowledge Proof Systems*（USENIX Security 2021 / `ePrint 2019/458`）；
  - Augustin Bariant et al., *The Algebraic FreeLunch: Efficient Gröbner Basis Attacks Against Arithmetization-Oriented Primitives*（CRYPTO 2024 / `ePrint 2024/347`）；
  - Ziyu Zhao et al., *Graeffe-Based Attacks on Poseidon and NTT Lower Bounds*（`ePrint 2025/1916`）。
- **复现对象**：在小型素域 $\mathbb{F}_{257}$ 上构造 2 分支 Hades/Poseidon 置换（$t=2$、幂次 S 盒 $x \mapsto x^3$、$2\times 2$ Cauchy MDS 矩阵 `[[2,1],[1,2]]`、全轮+部分轮混合），复现 **单变量 CICO（Constrained Input–Constrained Output）问题** 的精确牛顿差商插值、指数次数增长 $\deg = \alpha^r$ 与有限域求根验证。
- **严格边界**：本实验运行于小素域（$p=257$）与 1–4 轮缩减实例，用于教学与代数次数/CICO 机理验证，**不构成** 256-bit 素域上完整 Poseidon/Poseidon2 参数的破解。

## 2. 平台实测复现数据（$\mathbb{F}_{257}, \alpha = 3, \text{in}_1 = 0, \text{target\_out}_0 = 0$）

| 全轮 $R_F$ | 部分轮 $R_P$ | 总轮数 $r$ | 理论次数界 $3^r$ | 插值实测次数 | 留出点精确匹配 | 求得并正演验证的 CICO 根 |
| ---: | ---: | ---: | ---: | ---: | :---: | :--- |
| 1 | 0 | 1 | 3 | **3** | ✅ | `[30]` |
| 2 | 0 | 2 | 9 | **9** | ✅ | `[221]` |
| 2 | 1 | 3 | 27 | **27** | ✅ | `[36, 56, 209]` |
| 2 | 2 | 4 | 81 | **81** | ✅ | `[225]` |

- **关键观察**：
  1. 即使引入部分轮（仅在第一分支施加 $x^3$），因为 MDS 线性层将 $x$ 混合到所有分支，单变量 CICO 多项式次数依然精确按 $3^r$ 满额增长（`3 → 9 → 27 → 81`）；
  2. 只要插值查询点数 $\ge d+1$，无需知道轮常数或 MDS 细节，黑盒查询即可精确恢复整个有限域多项式并求得全部 CICO 原像解；
  3. 当 $3^r$ 接近 $p$ 时，单变量插值受限于多项式求根与 NTT 访存复杂度（见 Zhao et al. `2025/1916`），此时多变量 Gröbner 基 / FreeLunch 单项式序（`2024/347`）成为决定大素域安全边际的核心。

## 3. 复现入口与关联文件
- 实现：[ao_cico.py](file:///d:/毕设相关/symagent/src/symagent/analysis/ao_cico.py)
- 知识库方法卡：`ao-cico-algebraic`（[method-cards.yaml](file:///d:/毕设相关/symagent/kb/methods/method-cards.yaml)）
- 文献库：[frontier-ao-rebound-2026.yaml](file:///d:/毕设相关/symagent/kb/literature/frontier-ao-rebound-2026.yaml)

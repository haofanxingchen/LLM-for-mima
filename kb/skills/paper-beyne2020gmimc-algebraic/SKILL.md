---
name: paper-beyne2020gmimc-algebraic
description: "Paper reproduction playbook for Tim Beyne, Anne Canteaut, Itai Dinur, Maria Eichlseder, Gregor Leander, Gaëtan Leurent, María Naya-Plasencia, Léo Perrin, Yu Sasaki, Yosuke Todo, Friedrich Wiemer (2020, beyne2020gmimc-algebraic) - Out of Oddity — New Cryptanalytic Techniques Against Symmetric Primitives Optimized for Integrity Proof Systems"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, GMIMC, algebraic-zk-ao, beyne2020gmimc-algebraic]
---

# 论文复现指南：Out of Oddity — New Cryptanalytic Techniques Against Symmetric Primitives Optimized for Integrity Proof Systems（2020）

## 1. 论文信息与边界声明
- **论文**：Tim Beyne, Anne Canteaut, Itai Dinur, Maria Eichlseder, Gregor Leander, Gaëtan Leurent, María Naya-Plasencia, Léo Perrin, Yu Sasaki, Yosuke Todo, Friedrich Wiemer, *"Out of Oddity — New Cryptanalytic Techniques Against Symmetric Primitives Optimized for Integrity Proof Systems"*（CRYPTO 2020 (LNCS 12172, pp. 299-328)，2020；库内 slug `beyne2020gmimc-algebraic`）。
- **原始链接**：https://eprint.iacr.org/2020/188
- **关联算法**：`gmimc`｜分类：`algebraic/zk-ao`。
- **严格边界**：Live finite-difference algebraic degree proof over F_257 showing GMiMC-erf branch 3 retains univariate degree <= 3 (not d^2=9) after 2 rounds.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Develops new algebraic, univariate/multivariate interpolation, and higher-order differential attacks on arithmetization-oriented ciphers, breaking reduced- and originally proposed GMiMC-erf instances.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch17.py::repro_beyne2020gmimc_algebraic`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper beyne2020gmimc-algebraic`）。
- **实测核心指标**：
  - `prime_p`: `257`
  - `sbox_degree_d`: `3`
  - `2r_branch3_4th_finite_diff_mod_p`: `0`
  - `2r_branch0_4th_finite_diff_mod_p`: `238`
  - `slow_degree_growth_proven`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- GMiMC-erf 在大素域 F_p 上采用扩展 Feistel 单 S 盒更新，其高阶差分与单变量代数度增长在分支数 t 较大时显着慢于全 SPN，需足额轮数防插值与零和攻击。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper beyne2020gmimc-algebraic
symagent repro-paper beyne2020gmimc-algebraic --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch17.py`、`src/symagent/analysis/paper_repro_suite.py`

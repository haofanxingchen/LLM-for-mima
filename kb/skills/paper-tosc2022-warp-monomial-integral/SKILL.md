---
name: paper-tosc2022-warp-monomial-integral
description: "Paper reproduction playbook for Integral Cryptanalysis of WARP based on Monomial Prediction (2022, doi-10-46586-tosc-v2022-i2-92-112): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, WARP, monomial-prediction, integral, ANF, division-property, doi-10-46586-tosc-v2022-i2-92-112]
---

# 论文复现指南：WARP 单项式传播关系与差分/线性基础核验（2022）

## 1. 论文信息与边界声明
- **论文**：Hosein Hadipour, Maria Eichlseder, *"Integral Cryptanalysis of WARP based on Monomial Prediction"*（DOI 10.46586/tosc.v2022.i2.92-112, 2022；分类 `1.1-E`；库内 slug `doi-10-46586-tosc-v2022-i2-92-112`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2022.i2.92-112
- **严格边界**：提取 WARP 4-bit S 盒完整 ANF 单项式传播关系并验证 WARP 6 轮差分/线性特征；不含 32 轮完整单项式预测积分攻击。

## 2. 核心方法与建模要点
- **核心机制**：单项式预测（Monomial Prediction）将积分/零和判定归结为跟踪布尔多项式 ANF 中单项式 $x^u \to y^v$ 的所有传播路径数（模 2），其最底层原子即 S 盒的精确单项式传播表 `monomial_relation(SBOX)`。
- **复现步骤**：通过 `division.monomial_relation(_warp.SBOX)` 提取 WARP 4-bit S 盒全部 76 条精确 ANF 单项式传播边（代数次数 3），并配合 `warp_trail.search` / `warp_trail.search_linear` 验证 WARP 6 轮差分与线性最优特征。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`13.149s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper doi-10-46586-tosc-v2022-i2-92-112`
- **warp_sbox_monomial_transitions**：`76`
- **warp_sbox_algebraic_degree**：`3`
- **warp_6r_diff_log2**：`-12.0`
- **warp_6r_linear_corr_log2**：`-6.0`

## 4. 易错陷阱与方法边界
- 传统可分性只判断是否存在至少一条轨迹（可能高估非零项），而单项式预测需要统计奇数/偶数条轨迹的模 2 抵消。
- 提取 ANF 时若 Möbius 变换位序写反会导致整个单项式传播表错误。

## 5. 复现入口与关联文件
- Agent 工具：`search_division_property`、`reproduce_paper`
- 命令行：`symagent repro-paper doi-10-46586-tosc-v2022-i2-92-112 --json`
- [division.py](file:///d:/毕设相关/symagent/src/symagent/analysis/division.py)
- [warp_trail.py](file:///d:/毕设相关/symagent/src/symagent/analysis/warp_trail.py)

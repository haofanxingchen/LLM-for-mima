---
name: paper-eprint-2026-961-integral-present-twine-lblock
description: "Paper reproduction playbook for Delving Deep into Security Guarantees against Integral Distinguishers with Applications to PRESENT, TWINE and LBLOCK (2026, eprint-2026-961): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, monomial-prediction, integral, PRESENT, TWINE, LBlock, ANF, eprint-2026-961]
---

# 论文复现指南：PRESENT/TWINE/LBlock 抗积分区分安全保证与单项式预测复现（2026）

## 1. 论文信息与边界声明
- **论文**：Shuo Peng, Jiahui He, Kai Hu, Meiqin Wang, *"Delving Deep into Security Guarantees against Integral Distinguishers with Applications to PRESENT, TWINE and LBLOCK"*（ePrint 2026/961, 2026；分类 `1.1-E`；库内 slug `eprint-2026-961`）。
- **原始链接**：https://eprint.iacr.org/2026/961
- **严格边界**：结合 PRESENT 2r Möbius 单项式预测（与比特可分性一致）、TWINE/LBlock S 盒精确单项式边及 LBlock 4r 线性验证；不含 15+ 轮完整积分安全证明。

## 2. 核心方法与建模要点
- **单项式预测与可分性联动**：在布尔多项式 ANF 展开中，若输入活跃立方 $I$ 的最高次单项式 $\prod_{i \in I} x_i$ 在输出比特 $y_j$ 中的系数恒为 0，则 $y_j$ 在该立方上的异或和严格平衡。
- **复现验证**：(1) 调用 `nextgen_primitives.monomial_prediction_spn('present', 2, (0,1,2,3))` 通过 4 组随机密钥 Möbius 求和实证全部 `64/64` 输出比特零单项式系数，并与 CP-SAT 比特可分性证明完全一致；(2) 提取 TWINE（104 条边）与 LBlock-S0（108 条边）精确 S 盒单项式传播表并核验 LBlock 4r 线性特征（`-3.0`）。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`16.263s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper eprint-2026-961`
- **present_2r_zero_monomial_bits**：`64`
- **present_2r_division_consistent**：`True`
- **twine_sbox_monomial_edges**：`104`
- **lblock_s0_monomial_edges**：`108`
- **lblock_4r_linear_corr_log2**：`-3.0`

## 4. 易错陷阱与方法边界
- 多项式系数为 0 可能是“无轨迹可达”（可分性即可证）也可能是“偶数条轨迹模 2 抵消”（需单项式预测计数）。
- 仅用少量密钥做 Möbius 求和只能证明平衡性候选，严格安全保证需与 CP-SAT/SAT 模型联用。

## 5. 复现入口与关联文件
- Agent 工具：`run_advanced_primitive`、`search_division_property`、`reproduce_paper`
- 命令行：`symagent repro-paper eprint-2026-961 --json`
- [nextgen_primitives.py](file:///d:/毕设相关/symagent/src/symagent/analysis/nextgen_primitives.py)
- [division.py](file:///d:/毕设相关/symagent/src/symagent/analysis/division.py)

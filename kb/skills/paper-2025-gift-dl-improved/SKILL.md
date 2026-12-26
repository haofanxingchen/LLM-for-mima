---
name: paper-2025-gift-dl-improved
description: "Paper reproduction playbook for Improving the Differential-Linear Attack with Applications to GIFT-COFB, GIFT-64 and HyENA (2025, curated-2025-gift-dl-improved): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, GIFT, differential-linear, DLCT, CP-SAT, curated-2025-gift-dl-improved]
---

# 论文复现指南：GIFT-64 改进差分-线性（联合 DLCT）区分器（2025）

## 1. 论文信息与边界声明
- **论文**：see DOI, *"Improving the Differential-Linear Attack with Applications to GIFT-COFB, GIFT-64 and HyENA"*（Springer LNCS, 2025；分类 `1.1-C`；库内 slug `curated-2025-gift-dl-improved`）。
- **原始链接**：https://doi.org/10.1007/978-3-032-08124-7_1
- **严格边界**：用联合 CP-SAT 1-round DLCT 求解 GIFT-64 5 轮（2+1+2）差分-线性区分器；不含 10+ 轮 GIFT-COFB/HyENA 完整模式攻击。

## 2. 核心方法与建模要点
- **背景**：GIFT-64 的 4-bit S 盒在 DLCT 中存在多个满偏/高偏项，联合优化上段差分路径与下段线性掩码可以显著压缩单轮切换损失。
- **复现步骤**：利用 `differential_linear.plan_for('gift', 2, 2, middle_rounds=1, joint=True)` 在 GIFT-64 上联合求解 5 轮（2+1 DLCT+2）最优差分-线性区分器，并独立逐轮核验 DDT、DLCT 与 LAT 三段数值。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`2.926s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper curated-2025-gift-dl-improved`
- **total_rounds**：`5`
- **diff_log2**：`-3.415037`
- **lin_corr_log2**：`-2.0`
- **dl_corr_log2**：`-5.415037`
- **data_log2**：`10.830075`
- **input_diff**：`0000000e00000000`
- **output_mask**：`0001000800040002`

## 4. 易错陷阱与方法边界
- GIFT-64 与 GIFT-128 的比特置换不同，掩码与差分十六进制表示不可混用。
- 1 轮 DLCT 假设中段跨 S 盒独立，超过 1 轮中间层需改用多轮实验相关性测量。

## 5. 复现入口与关联文件
- Agent 工具：`search_differential_linear`、`reproduce_paper`
- 命令行：`symagent repro-paper curated-2025-gift-dl-improved --json`
- [differential_linear.py](file:///d:/毕设相关/symagent/src/symagent/analysis/differential_linear.py)
- [gift_diff.py](file:///d:/毕设相关/symagent/src/symagent/analysis/gift_diff.py)

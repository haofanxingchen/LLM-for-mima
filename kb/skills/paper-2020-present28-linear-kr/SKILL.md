---
name: paper-2020-present28-linear-kr
description: "Paper reproduction playbook for Improving Key-Recovery in Linear Attacks: Application to 28-Round PRESENT (2020, doi-10-1007-978-3-030-45721-1-9): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, PRESENT, linear, linear-hull, key-recovery, CP-SAT, doi-10-1007-978-3-030-45721-1-9]
---

# 论文复现指南：PRESENT 线性攻击与线性壳密钥恢复改进（2020）

## 1. 论文信息与边界声明
- **论文**：Antonio Flórez-Gutiérrez, María Naya-Plasencia, *"Improving Key-Recovery in Linear Attacks: Application to 28-Round PRESENT"*（DOI 10.1007/978-3-030-45721-1_9, 2020；分类 `1.1-B`；库内 slug `doi-10-1007-978-3-030-45721-1-9`）。
- **原始链接**：https://doi.org/10.1007/978-3-030-45721-1_9
- **严格边界**：复现 PRESENT 5 轮线性特征、同权值线性壳聚类与 7 轮线性密钥恢复复杂度核算；不含 28 轮 FFT 全密钥恢复。

## 2. 核心方法与建模要点
- **核心机制**：PRESENT 的位级线性层（pLayer）与 4-bit S 盒使大量单比特掩码轨迹聚集在同一对输入输出掩码上，形成显著线性壳效应（Linear Hull），外层配合部分解密与 FFT/子密钥分治可压低密钥恢复复杂度。
- **复现步骤**：通过 `present_linear.search` 求 PRESENT 5 轮最优单条线性特征，再用 `present_linear_hull.estimate` 枚举同权值线性壳轨迹，最后用 `attack.estimate_linear` 核算 5+2 轮线性密钥恢复的数据/时间复杂度与增益。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`19.636s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper doi-10-1007-978-3-030-45721-1-9`
- **present_5r_single_corr_log2**：`-8.0`
- **present_5r_hull_trails**：`12`
- **present_5r_hull_corr_log2**：`-8.0`
- **kr_7r_data_log2**：`17.0`
- **kr_7r_time_log2**：`33.0`
- **kr_7r_gain_bits**：`47.0`

## 4. 易错陷阱与方法边界
- 线性特征相关度 $c$ 与所需明密文对数关系为 $N \approx c^{-2} = 2^{-2\log_2|c|}$，误按 $2^{-\log_2|c|}$ 估算会少算一半指数。
- 单条轨迹的相关度符号可能在线性壳求和中发生相消干涉，壳估计必须标注独立密钥假设。

## 5. 复现入口与关联文件
- Agent 工具：`run_hull`、`estimate_attack_cost`、`reproduce_paper`
- 命令行：`symagent repro-paper doi-10-1007-978-3-030-45721-1-9 --json`
- [present_linear.py](file:///d:/毕设相关/symagent/src/symagent/analysis/present_linear.py)
- [present_linear_hull.py](file:///d:/毕设相关/symagent/src/symagent/analysis/present_linear_hull.py)

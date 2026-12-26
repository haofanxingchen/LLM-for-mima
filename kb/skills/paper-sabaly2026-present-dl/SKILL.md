---
name: paper-sabaly2026-present-dl
description: "Paper reproduction playbook for Differential-Linear Attacks from New Distinguishers: the case of SERPENT and PRESENT (2026, sabaly2026dl): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, differential-linear, DLCT, PRESENT, CP-SAT, joint-model, sabaly2026dl]
---

# 论文复现指南：PRESENT 联合 DLCT 差分-线性区分器自动构造（2026）

## 1. 论文信息与边界声明
- **论文**：Thierno Mamoudou Sabaly, Marine Minier, *"Differential-Linear Attacks from New Distinguishers: the case of SERPENT and PRESENT"*（ePrint 2026/205 / Designs, Codes and Cryptography, 2026；分类 `1.1-C`；库内 slug `sabaly2026dl`）。
- **原始链接**：https://eprint.iacr.org/2026/205
- **严格边界**：用单模型联合 CP-SAT 1-round DLCT 求解 PRESENT 5 轮（2+1+2）最优差分-线性区分器；不含 SERPENT 或高轮数实验相关性采样。

## 2. 核心方法与建模要点
- **联合三明治模型**：经典差分-线性（DL）攻击将密码拆分为 $E = E_2 \circ E_m \circ E_1$，其中 $E_1$ 为差分段、$E_2$ 为线性段、中间层 $E_m$ 通过差分-线性连接表（DLCT）精确耦合，总相关度估计为 $c_{\text{DL}} \approx p_{E_1} \cdot c_{\text{DLCT}} \cdot c_{E_2}^2$。
- **单模型 CP-SAT 求解**：调用 `differential_linear.plan_for('present', 2, 2, middle_rounds=1, joint=True)` 在单一 CP-SAT 模型中全局联合优化上段 DDT + 中段 1 轮 DLCT + 下段 LAT，彻底避免分段贪心拼接导致的 DLCT=0 冲突。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`3.223s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper sabaly2026dl`
- **total_rounds**：`5`
- **diff_log2**：`-4.0`
- **lin_corr_log2**：`-2.0`
- **dl_corr_log2**：`-6.0`
- **data_log2**：`12.0`
- **input_diff**：`00b0000000000000`
- **output_mask**：`0001000100000001`

## 4. 易错陷阱与方法边界
- 分别独立搜最优差分和最优线性后再强行拼接，往往在中层 S 盒撞上 `DLCT[a][b] == 0` 导致整体无效。
- DL 数据复杂度按 $O(c_{\text{DL}}^{-2})$ 计，而下段线性相关度在公式中取平方 $c_{E_2}^2$。

## 5. 复现入口与关联文件
- Agent 工具：`search_differential_linear`、`reproduce_paper`
- 命令行：`symagent repro-paper sabaly2026dl --json`
- [differential_linear.py](file:///d:/毕设相关/symagent/src/symagent/analysis/differential_linear.py)
- [spn.py](file:///d:/毕设相关/symagent/src/symagent/analysis/spn.py)

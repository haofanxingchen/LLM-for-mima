---
name: paper-eprint-2026-3079-thermo-clustering
description: "Paper reproduction playbook for Thermodynamic Objective for Differential Trail Clustering (2026, eprint-2026-3079): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, differential-hull, clustering, thermodynamic, PRESENT, CP-SAT, eprint-2026-3079]
---

# 论文复现指南：差分轨迹聚类的热力学目标函数与自由能增益（2026）

## 1. 论文信息与边界声明
- **论文**：Yunjae Hwang, Deukjo Hong, Seokhie Hong, Dongjae Lee, Jaechul Sung, Byoungjin Seok, *"Thermodynamic Objective for Differential Trail Clustering"*（ePrint 2026/3079, 2026；分类 `1.1-A`；库内 slug `eprint-2026-3079`）。
- **原始链接**：https://eprint.iacr.org/2026/3079
- **严格边界**：在 PRESENT 4–5 轮上实测同权值多路径枚举与配分函数自由能（聚类增益）；不含 16+ 轮完整热力学全局采样。

## 2. 核心方法与建模要点
- **核心思想**：单条最优差分特征仅给出差分概率的下界 $2^{-w_{\min}}$；论文将差分壳（differential hull）总概率类比统计物理配分函数 $Z(\beta) = \sum_{\tau} 2^{-\beta w(\tau)}$，自由能增益 $\Delta F = \log_2 Z(1) - (-w_{\min})$ 度量多条特征共享同一起终点 $(\alpha, \beta)$ 时的聚类放大效应。
- **建模**：在固定最优起终点后，利用 `present_hull.estimate(..., same_weight=True)` 在 CP-SAT 模型中逐条添加阻塞子句（blocking clauses）枚举同权值轨迹，计算精确聚类下界 `log2_lower_bound` 与聚类增益 `gap_log2`。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`13.579s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper eprint-2026-3079`
- **present_4r**：`trails_enumerated=3`, `best_trail_log2=-12.0`, `hull_log2=-11.66015`, `clustering_gap_log2=0.33985`
- **present_5r**：`trails_enumerated=12`, `best_trail_log2=-20.0`, `hull_log2=-19.07058`, `clustering_gap_log2=0.92942`

## 4. 易错陷阱与方法边界
- 仅靠单条最优特征权值判断最佳区分器端点可能错过聚类增益更强的次优端点。
- 枚举条数受 `max_trails` 截断，所得 `hull_log2` 严格为真实差分概率下界而非精确值。

## 5. 复现入口与关联文件
- Agent 工具：`run_hull`、`reproduce_paper`
- 命令行：`symagent repro-paper eprint-2026-3079 --json`
- [present_hull.py](file:///d:/毕设相关/symagent/src/symagent/analysis/present_hull.py)
- [paper_repro_suite.py](file:///d:/毕设相关/symagent/src/symagent/analysis/paper_repro_suite.py)

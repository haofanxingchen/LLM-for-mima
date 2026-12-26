---
name: paper-eprint-2025-096-autodiver
description: "Paper reproduction playbook for AutoDiVer: Automatically Verifying Differential Characteristics and Learning Key Conditions (2025, eprint-2025-096-autodiver): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, AutoDiVer, differential-verification, empirical, PRESENT, RECTANGLE, eprint-2025-096-autodiver]
---

# 论文复现指南：AutoDiVer — 差分特征自动实证验证与条件核对（2025）

## 1. 论文信息与边界声明
- **论文**：Kai Hu, Patrick Derbez, Maria Eichlseder, *"AutoDiVer: Automatically Verifying Differential Characteristics and Learning Key Conditions"*（ePrint 2025/096, 2025；分类 `1.1-A`；库内 slug `eprint-2025-096-autodiver`）。
- **原始链接**：https://eprint.iacr.org/2025/096
- **严格边界**：对 PRESENT/RECTANGLE 3 轮精确差分特征做 fresh-key 4096 对经验验证；不含多轮 SAT 密钥条件自动学习。

## 2. 核心方法与建模要点
- **核心动机**：自动化搜索出的高轮差分特征在独立轮假设下可能因轮间 S 盒值冲突或密钥条件不兼容而实际概率为 0（不可实现特征）。
- **复现步骤**：先用 `spn.search` 求取 PRESENT 3 轮与 RECTANGLE 3 轮精确最优差分特征（`verified=True`），再对 PRESENT 3 轮的精确输入输出差分在 4096 组**完全随机新鲜密钥（fresh keys）**下直接调用参考加密实现 `PresentCipher(..., rounds=3)` 采样，检验经验命中率 $\hat{p}$ 与理论概率 $2^{-8}$ 的一致性。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`3.184s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper eprint-2025-096-autodiver`
- **present_3r_trail_log2**：`-8.0`
- **present_3r_input_diff**：`000b000000000000`
- **present_3r_output_diff**：`8008000880088008`
- **present_3r_empirical_hits**：`13`
- **present_3r_empirical_samples**：`4096`
- **present_3r_empirical_log2**：`-8.3`
- **rectangle_3r_trail_log2**：`-7.0`
- **rectangle_3r_verified**：`True`

## 4. 易错陷阱与方法边界
- 在单一固定密钥下测试差分概率可能因弱密钥/强密钥条件产生数倍偏差，必须使用 fresh keys 抽样。
- 独立轮假设下的理论特征概率只反映单条路径，经验差分概率实际上是整个差分壳之和。

## 5. 复现入口与关联文件
- Agent 工具：`evaluate_distinguisher`、`reproduce_paper`
- 命令行：`symagent repro-paper eprint-2025-096-autodiver --json`
- [spn.py](file:///d:/毕设相关/symagent/src/symagent/analysis/spn.py)
- [paper_repro_suite.py](file:///d:/毕设相关/symagent/src/symagent/analysis/paper_repro_suite.py)

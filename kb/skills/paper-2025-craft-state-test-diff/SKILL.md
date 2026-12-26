---
name: paper-2025-craft-state-test-diff
description: "Paper reproduction playbook for The State-Test Technique on Differential Attacks: a 26-Round Attack on Craft and Other Applications (2025, doi-10-1007-978-981-95-5018-0-9): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, CRAFT, differential, state-test, key-recovery, CP-SAT, doi-10-1007-978-981-95-5018-0-9]
---

# 论文复现指南：CRAFT 差分分析的 State-Test 密钥恢复复杂度建模（2025）

## 1. 论文信息与边界声明
- **论文**：Dounia M’Foukh, María Naya-Plasencia, Patrick Neumann, *"The State-Test Technique on Differential Attacks: a 26-Round Attack on Craft and Other Applications"*（DOI 10.1007/978-981-95-5018-0_9, 2025；分类 `1.1-A`；库内 slug `doi-10-1007-978-981-95-5018-0-9`）。
- **原始链接**：https://doi.org/10.1007/978-981-95-5018-0_9
- **严格边界**：复现 CRAFT 6/8 轮精确 CP-SAT 差分特征与 10 轮外层密钥恢复复杂度模型；不含论文 26 轮完整 tweakey State-Test 攻击。

## 2. 核心方法与建模要点
- **结构特性**：CRAFT 采用 64-bit 对合（involutory）4-bit S 盒与低权重 MDS 风格 MixColumn + 轻量 Tweakey 编排，易于构造高概率截断/具体差分特征。
- **建模与估算**：通过 `craft_trail.search` 在 CP-SAT 中精确搜索 CRAFT 6 轮与 8 轮最优差分特征（独立复核每轮 S 盒 DDT 概率与线性层传播），再以 `attack.estimate_differential` 叠加 2 轮外层密钥恢复（猜测 16-bit、8-bit 过滤），核算出 10 轮数据/时间复杂度与相对 $2^{128}$ 穷举的比特增益。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`11.196s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper doi-10-1007-978-981-95-5018-0-9`
- **craft_6r_log2**：`-28.0`
- **craft_6r_active_sboxes**：`14`
- **craft_8r_log2**：`-52.0`
- **craft_8r_active_sboxes**：`26`
- **kr_10r_data_log2**：`53.0`
- **kr_10r_time_log2**：`61.0`
- **kr_10r_gain_bits**：`67.0`

## 4. 易错陷阱与方法边界
- 混淆单密钥（SK）特征与相关 Tweakey（RTK）特征的轮数基准，必须明确区分单密钥 8r/10r 边界与论文 26r RTK State-Test 攻击。
- 外层猜测比特与提前过滤（early-abort / state-test）若重复扣减会低估时间复杂度。

## 5. 复现入口与关联文件
- Agent 工具：`search_differential`、`estimate_attack_cost`、`reproduce_paper`
- 命令行：`symagent repro-paper doi-10-1007-978-981-95-5018-0-9 --json`
- [craft_trail.py](file:///d:/毕设相关/symagent/src/symagent/analysis/craft_trail.py)
- [attack.py](file:///d:/毕设相关/symagent/src/symagent/attack.py)

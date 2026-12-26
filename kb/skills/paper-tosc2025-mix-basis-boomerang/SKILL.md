---
name: paper-tosc2025-mix-basis-boomerang
description: "Paper reproduction playbook for Mix-Basis Geometric Approach to Boomerang Distinguishers (2025, doi-10-46586-tosc-v2025-i3-693-728): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, boomerang, BCT, UBCT, LBCT, RECTANGLE, LED, PRINCE, doi-10-46586-tosc-v2025-i3-693-728]
---

# 论文复现指南：混合基几何回旋镖分析：RECTANGLE/LED/PRINCE 联合 BCT 与全表不变量（2025）

## 1. 论文信息与边界声明
- **论文**：Chengcheng Chang, Hosein Hadipour, Kai Hu, Muzhou Li, Meiqin Wang, *"Mix-Basis Geometric Approach to Boomerang Distinguishers"*（DOI 10.46586/tosc.v2025.i3.693-728, 2025；分类 `1.1-D`；库内 slug `doi-10-46586-tosc-v2025-i3-693-728`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2025.i3.693-728
- **严格边界**：在 RECTANGLE/LED/PRINCE 上求解 3 轮联合 BCT 区分器并核验全部 BCT/UBCT/LBCT/FBCT 恒等式；不含几何混合基全状态高轮展开。

## 2. 核心方法与建模要点
- **核心方法**：通过联合 BCT/UBCT/LBCT/FBCT 几何性质刻画中层多轮回旋镖切换结构，在统一 CP-SAT 模型下同时评估位切片（RECTANGLE）、MDS 列混合（LED）与类 FX 反射结构（PRINCE）的 3 轮回旋镖下界。
- **复现验证**：在 RECTANGLE、LED 与 PRINCE 上求得 3 轮联合 BCT 回旋镖界均为 **`-8.0`**，并独立验证三者 S 盒的 BCT/UBCT/LBCT/FBCT 全部数学恒等式（边界、偶性、DDT 支配性、求和归约与对称性）。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`6.754s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper doi-10-46586-tosc-v2025-i3-693-728`
- **rectangle_3r_bct_log2**：`-8.0`
- **led_3r_bct_log2**：`-8.0`
- **prince_3r_bct_log2**：`-8.0`
- **all_3_sbox_bct_invariants_ok**：`True`

## 4. 易错陷阱与方法边界
- PRINCE 采用反射核心（forward + $M'$ + backward），超过中心轮的回旋镖必须改用逆 S 盒的 BCT。
- UBCT/LBCT 求和必等于对应 BCT 项，可用作查表实现的强一致性单元测试。

## 5. 复现入口与关联文件
- Agent 工具：`search_boomerang`、`analyze_sbox`、`reproduce_paper`
- 命令行：`symagent repro-paper doi-10-46586-tosc-v2025-i3-693-728 --json`
- [boomerang.py](file:///d:/毕设相关/symagent/src/symagent/analysis/boomerang.py)
- [sbox_analyzer.py](file:///d:/毕设相关/symagent/src/symagent/analysis/sbox_analyzer.py)

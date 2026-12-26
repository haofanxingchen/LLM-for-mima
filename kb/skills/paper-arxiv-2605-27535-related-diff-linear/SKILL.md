---
name: paper-arxiv-2605-27535-related-diff-linear
description: "Paper reproduction playbook for Analyzing Linear Layers in Related-Differential Cryptanalysis (2026, arxiv-2605-27535): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, linear-layer, truncated-differential, related-tweakey, SKINNY, CRAFT, MIDORI, arxiv-2605-27535]
---

# 论文复现指南：相关差分密码分析中的线性层作用：单密钥 vs 相关 Tweakey 截断对比（2026）

## 1. 论文信息与边界声明
- **论文**：Yogesh Kumar, Akshay Ankush Yadav, Susanta Samanta, *"Analyzing Linear Layers in Related-Differential Cryptanalysis"*（arXiv 2605.27535, 2026；分类 `1.1-A`；库内 slug `arxiv-2605-27535`）。
- **原始链接**：https://arxiv.org/abs/2605.27535
- **严格边界**：用单元级截断差分 CP-SAT 对比 SKINNY 单密钥 vs 相关 Tweakey 抵消效应以及 CRAFT/MIDORI 活跃下界；不含字节值级具体密钥编排方程。

## 2. 核心方法与建模要点
- **核心机理**：线性层分支数与行移位结构共同决定单密钥活跃单元下界；但在相关 Tweakey（Related-Tweakey）模型下，若 Tweakey 注入位置与线性层稀疏行匹配，可通过有限次单元抵消（cancellations）大幅压低活跃 S 盒数。
- **复现对比**：调用 `nextgen_primitives.truncated_diff_search` 在 CP-SAT 中严格求解：SKINNY 6 轮单密钥最小活跃单元为 **16**，而允许 2 次相关 Tweakey 抵消后骤降至 **1**；同步给出 CRAFT 5r（2）与 MIDORI 4r（4）截断下界。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`0.139s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper arxiv-2605-27535`
- **skinny_6r_sk_active**：`16`
- **skinny_6r_rtk_active**：`1`
- **craft_5r_sk_active**：`2`
- **midori_4r_sk_active**：`4`
- **rtk_strictly_reduces_active**：`True`

## 4. 易错陷阱与方法边界
- 单元级截断模型只约束非零/零位置与分支数，相关 Tweakey 抵消还需进一步核验密钥编排 LFSR 能否在具体值上实现抵消。
- SKINNY 仅向第 0、1 行加轮 Tweakey，建模时必须禁止第 2、3 行出现 Tweakey 抵消。

## 5. 复现入口与关联文件
- Agent 工具：`run_advanced_primitive`、`reproduce_paper`
- 命令行：`symagent repro-paper arxiv-2605-27535 --json`
- [nextgen_primitives.py](file:///d:/毕设相关/symagent/src/symagent/analysis/nextgen_primitives.py)

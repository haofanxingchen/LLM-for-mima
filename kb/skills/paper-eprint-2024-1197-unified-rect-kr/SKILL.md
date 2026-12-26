---
name: paper-eprint-2024-1197-unified-rect-kr
description: "Paper reproduction playbook for Optimizing Rectangle and Boomerang Attacks: A Unified and Generic Framework for Key Recovery (2024, eprint-2024-1197-unified-rectangle-kr): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, rectangle, boomerang, BCT, PRESENT, MIDORI, SKINNY, CP-SAT, eprint-2024-1197-unified-rectangle-kr]
---

# 论文复现指南：统一矩形/回旋镖优化框架：PRESENT、MIDORI 与 SKINNY 联合 BCT 对比（2024）

## 1. 论文信息与边界声明
- **论文**：Qianqian Yang, Ling Song, Nana Zhang, Danping Shi, Libo Wang, Jiahao Zhao, Lei Hu, Jian Weng, *"Optimizing Rectangle and Boomerang Attacks: A Unified and Generic Framework for Key Recovery"*（IACR ePrint 2024/1197, 2024；分类 `1.1-D`；库内 slug `eprint-2024-1197-unified-rectangle-kr`）。
- **原始链接**：https://eprint.iacr.org/2024/1197
- **严格边界**：在 PRESENT/MIDORI/SKINNY 三个 SPN 上统一运行单模型联合 1r BCT 5 轮区分器；不含外层多轮动态密钥猜测树优化。

## 2. 核心方法与建模要点
- **统一三明治优化**：通过单一 CP-SAT 模型同时联合优化上段差分 $E_0$、中段 1 轮 BCT 切换 $E_m$ 与下段差分 $E_1$，直接最小化真实回旋镖权值 $2w(E_0) + w_{\text{BCT}}(E_m) + 2w(E_1)$。
- **跨结构对比**：在同一 5 轮（2+1 BCT+2）配置下实测：PRESENT 与 SKINNY-64 均为 **`-16.0`**，而采用分支数 4 混合列的 MIDORI-64 降至 **`-32.0`**，直观量化高分支数线性层对回旋镖的压制效果。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`8.669s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper eprint-2024-1197-unified-rectangle-kr`
- **present_5r_bct_log2**：`-16.0`
- **midori_5r_bct_log2**：`-32.0`
- **skinny_5r_bct_log2**：`-16.0`

## 4. 易错陷阱与方法边界
- 仅用单密钥联合 BCT 权重比较不同密码时，需注意各密码单轮扩散强度（如 MIDORI $B_d=4$ vs SKINNY $B_d=2$）带来的结构差异。
- 完整矩形攻击还须将外层密钥恢复猜测成本与明文结构开销纳入统一目标函数。

## 5. 复现入口与关联文件
- Agent 工具：`search_boomerang`、`reproduce_paper`
- 命令行：`symagent repro-paper eprint-2024-1197-unified-rectangle-kr --json`
- [boomerang.py](file:///d:/毕设相关/symagent/src/symagent/analysis/boomerang.py)

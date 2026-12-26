---
name: paper-eprint-2023-1419-gift64-rectangle
description: "Paper reproduction playbook for Improving the Rectangle Attack on GIFT-64 (2023, eprint-2023-1419): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, GIFT, rectangle, boomerang, BCT, UBCT, LBCT, CP-SAT, eprint-2023-1419]
---

# 论文复现指南：GIFT-64 联合 BCT 三明治回旋镖与矩形区分器改进（2023）

## 1. 论文信息与边界声明
- **论文**：Yincen Chen, Nana Zhang, Xuanyu Liang, Ling Song, Qianqian Yang, Zhuohui Feng, *"Improving the Rectangle Attack on GIFT-64"*（ePrint 2023/1419, 2023；分类 `1.1-D`；库内 slug `eprint-2023-1419`）。
- **原始链接**：https://eprint.iacr.org/2023/1419
- **严格边界**：复现 GIFT-64 5 轮联合 CP-SAT 1-round BCT 回旋镖/矩形区分器及 BCT/UBCT/LBCT 不变量；不含 22–24 轮矩形密钥恢复。

## 2. 核心方法与建模要点
- **核心机制**：矩形（Rectangle）攻击将自适应选密文回旋镖转化为纯选明文四元组碰撞，核心区分概率由三明治公式 $p^2 \cdot r_{\text{BCT}} \cdot q^2$ 决定。
- **复现步骤**：调用 `boomerang.plan_for('gift', 2, 2, middle_rounds=1, joint=True)` 在单一 CP-SAT 模型中全局最小化 $2w(E_0) + w_{\text{BCT}}(E_m) + 2w(E_1)$，同时通过 `sbox_analyzer.verify_boomerang_table_invariants` 核验 GIFT S 盒的 BCT/UBCT/LBCT/FBCT 全部数学恒等式。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`2.437s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper eprint-2023-1419`
- **gift_5r_bct_boomerang_log2**：`-13.66015`
- **gift_5r_upper_log2**：`-3.415037`
- **gift_5r_lower_log2**：`-3.415037`
- **gift_5r_data_log2**：`15.66015`
- **gift_sbox_bct_invariants_ok**：`True`

## 4. 易错陷阱与方法边界
- 分段独立搜上下路径再查 BCT 极易得到次优解甚至零切换；单模型联合优化可避免切换冲突。
- 必须区分四元组概率 $2^{-13.66}$ 与矩形攻击数据复杂度（还需考虑明文结构与过滤成本）。

## 5. 复现入口与关联文件
- Agent 工具：`search_boomerang`、`analyze_sbox`、`reproduce_paper`
- 命令行：`symagent repro-paper eprint-2023-1419 --json`
- [boomerang.py](file:///d:/毕设相关/symagent/src/symagent/analysis/boomerang.py)
- [sbox_analyzer.py](file:///d:/毕设相关/symagent/src/symagent/analysis/sbox_analyzer.py)

---
name: paper-eprint-2021-661-gift128-linear
description: "Paper reproduction playbook for Linear Cryptanalyses of Three AEADs with GIFT-128 as Underlying Primitives (2021, eprint-2021-661): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, GIFT, linear, linear-hull, AEAD, CP-SAT, eprint-2021-661]
---

# 论文复现指南：GIFT 系列 AEAD 底层置换的线性特征与线性壳分析（2021）

## 1. 论文信息与边界声明
- **论文**：Ling Sun, Wei Wang, Meiqin Wang, *"Linear Cryptanalyses of Three AEADs with GIFT-128 as Underlying Primitives"*（ePrint 2021/661, 2021；分类 `1.1-B`；库内 slug `eprint-2021-661`）。
- **原始链接**：https://eprint.iacr.org/2021/661
- **严格边界**：复现 GIFT 4/5 轮 CP-SAT 最优线性特征与 4 轮同权值线性壳聚类；不含 GIFT-128 AEAD 模式长轮数攻击。

## 2. 核心方法与建模要点
- **核心观察**：基于 GIFT 的 NIST LWC 候选（GIFT-COFB / HyENA / SUNDAE-GIFT）共享 4-bit S 盒与规则位置换结构，其低轮线性特征相关度衰减平缓。
- **复现步骤**：调用 `gift_linear.search` 精确求出 GIFT 4 轮（`-5.0`）与 5 轮（`-7.0`）最优线性特征，并经 `gift_linear_hull.estimate(4)` 复核同权值线性壳轨迹，全部独立验算通过。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`13.295s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper eprint-2021-661`
- **gift_4r_lin_corr_log2**：`-5.0`
- **gift_5r_lin_corr_log2**：`-7.0`
- **gift_4r_hull_trails**：`1`
- **gift_4r_hull_corr_log2**：`None`

## 4. 易错陷阱与方法边界
- GIFT-64 与 GIFT-128 的 S 盒相同但位置换维度不同（64 vs 128 bit），轮数界不可直接平移。
- AEAD 模式还涉及关联数据吸收与认证标签截断，底层置换线性特征仅提供基础区分界。

## 5. 复现入口与关联文件
- Agent 工具：`run_hull`、`reproduce_paper`
- 命令行：`symagent repro-paper eprint-2021-661 --json`
- [gift_linear.py](file:///d:/毕设相关/symagent/src/symagent/analysis/gift_linear.py)
- [gift_linear_hull.py](file:///d:/毕设相关/symagent/src/symagent/analysis/gift_linear_hull.py)

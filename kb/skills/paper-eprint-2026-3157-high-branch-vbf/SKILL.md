---
name: paper-eprint-2026-3157-high-branch-vbf
description: "Paper reproduction playbook for Vectorial Boolean Functions with High Linear and Differential Branch Numbers (2026, eprint-2026-3157): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, branch-number, MDS, VBF, S-box, LED, MIDORI, PRINCE, SKINNY, eprint-2026-3157]
---

# 论文复现指南：高线性与差分分支数向量布尔函数及 SPN 列矩阵穷举核验（2026）

## 1. 论文信息与边界声明
- **论文**：Anne Canteaut, Shahram Rasoolzadeh, *"Vectorial Boolean Functions with High Linear and Differential Branch Numbers"*（ePrint 2026/3157, 2026；分类 `1.3-K`；库内 slug `eprint-2026-3157`）。
- **原始链接**：https://eprint.iacr.org/2026/3157
- **严格边界**：穷举全部 2^16-1 非零 4-nibble 列向量验证 LED(MDS=5)、MIDORI(4)、PRINCE(4)、SKINNY(2) 的精确差分与线性分支数及 64-bit 满秩性，并对比主流 4-bit S 盒指标。

## 2. 核心方法与建模要点
- **分支数定义**：对作用于 $m$ 个 $w$-bit 字上的线性变换 $M$，差分分支数 $B_d(M) = \min_{x \ne 0}(\text{wt}_w(x) + \text{wt}_w(M x))$、线性分支数 $B_l(M) = \min_{x \ne 0}(\text{wt}_w(x) + \text{wt}_w(M^T x))$，满足 Singleton 上界 $B_d, B_l \le m + 1$（取等号时称为 MDS）。
- **穷举精确验证**：调用 `advanced_primitives.compute_linear_branch_number` 穷举全部 $2^{16}-1 = 65535$ 个非零 4-nibble 列向量，严格测出 LED（`B_d=5, B_l=5, MDS=True`）、MIDORI（`4, 4`）、PRINCE（`4, 4`）、SKINNY（`2, 2`）的精确分支数及全 64-bit 线性层满秩性（`rank=64`），并与 PRESENT/GIFT/SKINNY4/PRINCE S 盒的 DU/NL/代数次数横向对照。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`0.405s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper eprint-2026-3157`
- **column_branch_numbers**：`led={'bd': 5, 'bl': 5, 'is_mds': True, 'full_rank': 64}`, `midori={'bd': 4, 'bl': 4, 'is_mds': False, 'full_rank': 64}`, `skinny={'bd': 2, 'bl': 2, 'is_mds': False, 'full_rank': 64}`, `prince={'bd': 4, 'bl': 4, 'is_mds': False, 'full_rank': 64}`
- **sbox_metrics**：`present={'du': 4, 'nl': 4.0, 'deg': 3}`, `gift={'du': 6, 'nl': 4.0, 'deg': 3}`, `skinny4={'du': 4, 'nl': 4.0, 'deg': 3}`, `prince={'du': 4, 'nl': 4.0, 'deg': 3}`

## 4. 易错陷阱与方法边界
- 差分分支数由 $M$ 决定而线性分支数由转置矩阵 $M^T$（或 $M^{-T}$）决定；对非对称二进制矩阵两者可能不等，必须分别穷举计算。
- 分支数只衡量单轮活跃单元下界，整体安全设计仍需与 S 盒 DU/NL 及多轮宽轨迹共同权衡。

## 5. 复现入口与关联文件
- Agent 工具：`run_advanced_primitive`、`analyze_sbox`、`reproduce_paper`
- 命令行：`symagent repro-paper eprint-2026-3157 --json`
- [advanced_primitives.py](file:///d:/毕设相关/symagent/src/symagent/analysis/advanced_primitives.py)
- [spn.py](file:///d:/毕设相关/symagent/src/symagent/analysis/spn.py)

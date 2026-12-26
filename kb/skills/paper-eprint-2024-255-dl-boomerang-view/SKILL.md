---
name: paper-eprint-2024-255-dl-boomerang-view
description: "Paper reproduction playbook for Revisiting Differential-Linear Attacks via a Boomerang Perspective With Application to AES, Ascon, CLEFIA, SKINNY, PRESENT, KNOT, TWINE, WARP, LBlock, Simeck, and SERPENT (2024, eprint-2024-255): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, differential-linear, boomerang, DLCT, BCT, SKINNY, LBlock, CLEFIA, eprint-2024-255]
---

# 论文复现指南：从回旋镖视角重审差分-线性攻击：SKINNY/LBlock/CLEFIA 横向复现（2024）

## 1. 论文信息与边界声明
- **论文**：Hosein Hadipour, Patrick Derbez, Maria Eichlseder, *"Revisiting Differential-Linear Attacks via a Boomerang Perspective With Application to AES, Ascon, CLEFIA, SKINNY, PRESENT, KNOT, TWINE, WARP, LBlock, Simeck, and SERPENT"*（ePrint 2024/255, 2024；分类 `1.1-C`；库内 slug `eprint-2024-255`）。
- **原始链接**：https://eprint.iacr.org/2024/255
- **严格边界**：在 SKINNY-64 上同轮数并列比较联合 1r DLCT 与 1r BCT 区分器，并核验 LBlock 4r 与 CLEFIA 1r 差分特征；不含全 11 密码多轮表枚举。

## 2. 核心方法与建模要点
- **统一视角**：将差分-线性（DL）三明治中的中层 DLCT 切换与回旋镖三明治中的中层 BCT 切换置于同一联合 CP-SAT 框架下直接对比：相同轮数（2+1+2 = 5 轮）下，DL 下段仅付出单线性相关度 $c_{E_2}^2$，而回旋镖上下两段均平方（$p^2 q^2$）。
- **复现结果**：在 SKINNY-64 5 轮上联合求得 DL 相关度 `-6.0` 与 BCT 回旋镖概率 `-16.0`；同步核验 LBlock 4r 差分（`-6.0`）与 CLEFIA 1r 差分轨迹。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`8.525s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper eprint-2024-255`
- **skinny_5r_dl_corr_log2**：`-6.0`
- **skinny_5r_bct_log2**：`-16.0`
- **lblock_4r_diff_log2**：`-6.0`
- **clefia_1r_active_bits**：`1`

## 4. 易错陷阱与方法边界
- 比较 DL 相关度 $c$ 与回旋镖概率 $p_b$ 的数据量时，DL 需 $O(c^{-2})$ 对而回旋镖需 $O(p_b^{-1})$ 四元组，换算口径务必统一。
- 单轮连接表（DLCT/BCT）扩展到多轮中层需额外追踪跨轮位依赖。

## 5. 复现入口与关联文件
- Agent 工具：`search_differential_linear`、`search_boomerang`、`reproduce_paper`
- 命令行：`symagent repro-paper eprint-2024-255 --json`
- [differential_linear.py](file:///d:/毕设相关/symagent/src/symagent/analysis/differential_linear.py)
- [boomerang.py](file:///d:/毕设相关/symagent/src/symagent/analysis/boomerang.py)
- [lblock_trail.py](file:///d:/毕设相关/symagent/src/symagent/analysis/lblock_trail.py)
- [clefia_trail.py](file:///d:/毕设相关/symagent/src/symagent/analysis/clefia_trail.py)

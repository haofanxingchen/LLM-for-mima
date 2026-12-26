---
name: paper-tosc2021-skinny-craft-rectangle
description: "Paper reproduction playbook for Improved Rectangle Attacks on SKINNY and CRAFT (2021, doi-10-46586-tosc-v2021-i2-140-198): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, SKINNY, CRAFT, rectangle, boomerang, BCT, FBCT, doi-10-46586-tosc-v2021-i2-140-198]
---

# 论文复现指南：SKINNY-64 与 CRAFT 矩形攻击的 BCT/UBCT/LBCT 联合建模（2021）

## 1. 论文信息与边界声明
- **论文**：Hosein Hadipour, Nasour Bagheri, Ling Song, *"Improved Rectangle Attacks on SKINNY and CRAFT"*（DOI 10.46586/tosc.v2021.i2.140-198, 2021；分类 `1.1-D`；库内 slug `doi-10-46586-tosc-v2021-i2-140-198`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2021.i2.140-198
- **严格边界**：复现 SKINNY-64 5 轮联合 BCT 区分器与 CRAFT S 盒精确 BCT/UBCT/LBCT/FBCT 谱；不含完整相关密钥矩形攻击。

## 2. 核心方法与建模要点
- **核心特性**：SKINNY-64 的稀疏 MixColumns 与 CRAFT 的对合 S 盒（$	ext{BCT}$ 均匀度高达 16）使其在中层切换中具有高概率回旋镖窗口。
- **复现验证**：在 SKINNY-64 上运行联合 CP-SAT 5 轮（2+1 BCT+2）三明治回旋镖搜索，同时用 `sbox_analyzer.full_sbox_report` 精确验证 CRAFT 4-bit S 盒的 DU、BCT 均匀度、FBCT 均匀度及 UBCT/LBCT 求和归约不变量。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`2.245s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper doi-10-46586-tosc-v2021-i2-140-198`
- **skinny_5r_bct_boomerang_log2**：`-16.0`
- **skinny_5r_upper_log2**：`-4.0`
- **skinny_5r_lower_log2**：`-4.0`
- **craft_sbox_du**：`4`
- **craft_sbox_bct_uniformity**：`16`
- **craft_sbox_fbct_uniformity**：`8`
- **craft_bct_invariants_ok**：`True`

## 4. 易错陷阱与方法边界
- CRAFT S 盒为对合（involution），其 BCT 均匀度（16）远大于 DDT 均匀度（4），不可误用 DDT 近似中层切换。
- 相关密钥/Tweakey 矩形攻击需额外计入密钥编排抵消条件，本复现严格限定于单密钥边界。

## 5. 复现入口与关联文件
- Agent 工具：`search_boomerang`、`analyze_sbox`、`reproduce_paper`
- 命令行：`symagent repro-paper doi-10-46586-tosc-v2021-i2-140-198 --json`
- [boomerang.py](file:///d:/毕设相关/symagent/src/symagent/analysis/boomerang.py)
- [sbox_analyzer.py](file:///d:/毕设相关/symagent/src/symagent/analysis/sbox_analyzer.py)

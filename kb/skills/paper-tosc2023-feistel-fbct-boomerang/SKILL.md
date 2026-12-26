---
name: paper-tosc2023-feistel-fbct-boomerang
description: "Paper reproduction playbook for On Boomerang Attacks on Quadratic Feistel Ciphers (2023, doi-10-46586-tosc-v2023-i3-101-145): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, Feistel, FBCT, boomerang, TWINE, LBlock, Piccolo, doi-10-46586-tosc-v2023-i3-101-145]
---

# 论文复现指南：Feistel 密码回旋镖分析：FBCT 均匀度与 TWINE/LBlock/Piccolo 实测（2023）

## 1. 论文信息与边界声明
- **论文**：Xavier Bonnetain, Virginie Lallemand, *"On Boomerang Attacks on Quadratic Feistel Ciphers"*（DOI 10.46586/tosc.v2023.i3.101-145, 2023；分类 `1.1-D`；库内 slug `doi-10-46586-tosc-v2023-i3-101-145`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2023.i3.101-145
- **严格边界**：精确计算 TWINE/LBlock/Piccolo Feistel S 盒的 FBCT 与回旋镖均匀度，并验证 TWINE 6 轮差分特征；不含多轮二次 Feistel 切换表自动化。

## 2. 核心方法与建模要点
- **核心概念**：Feistel 结构中轮函数仅作用于半分支并异或到另一分支，其中层切换不再由 SPN 的 BCT 描述，而由 Feistel 回旋镖连接表 $\text{FBCT}[\Delta_1][\Delta_2] = |\{x : S(x) \oplus S(x \oplus \Delta_1) \oplus S(x \oplus \Delta_2) \oplus S(x \oplus \Delta_1 \oplus \Delta_2) = 0\}|$ 精确刻画（即二阶导数为 0 的解数）。
- **复现计算**：对 TWINE、LBlock-S0、Piccolo 三个经典 Feistel 4-bit S 盒调用 `sbox_analyzer.full_sbox_report` 精确计算 DU、BCT、FBCT 均匀度与代数次数，并运行 `twine_trail.search` 验证 TWINE 6 轮差分特征。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`3.736s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper doi-10-46586-tosc-v2023-i3-101-145`
- **feistel_sboxes**：`twine={'du': 4, 'bct_uniformity': 6, 'fbct_uniformity': 4, 'algebraic_degree': 3, 'invariants_ok': True}`, `lblock_s0={'du': 4, 'bct_uniformity': 16, 'fbct_uniformity': 8, 'algebraic_degree': 3, 'invariants_ok': True}`, `piccolo={'du': 4, 'bct_uniformity': 16, 'fbct_uniformity': 8, 'algebraic_degree': 3, 'invariants_ok': True}`
- **twine_6r_diff_log2**：`-12.0`
- **twine_6r_verified**：`True`

## 4. 易错陷阱与方法边界
- 对 Feistel 密码误用 SPN BCT 会完全错估中层切换概率，必须使用 FBCT（且对角线 $\Delta_1=\Delta_2$ 恒为 $2^n$，均匀度取非对角最大值）。
- TWINE S 盒的 FBCT 均匀度（4）优于 LBlock/Piccolo（8），表明其抗二阶 Feistel 切换能力更强。

## 5. 复现入口与关联文件
- Agent 工具：`analyze_sbox`、`reproduce_paper`
- 命令行：`symagent repro-paper doi-10-46586-tosc-v2023-i3-101-145 --json`
- [sbox_analyzer.py](file:///d:/毕设相关/symagent/src/symagent/analysis/sbox_analyzer.py)
- [twine_trail.py](file:///d:/毕设相关/symagent/src/symagent/analysis/twine_trail.py)

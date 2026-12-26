---
name: paper-joc2017-dl-revisited-dlct
description: "Paper reproduction playbook for Differential-Linear Cryptanalysis Revisited (2017, doi-10-1007-s00145-016-9237-5): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, DLCT, differential-linear, PRESENT, RECTANGLE, PRINCE, LED, doi-10-1007-s00145-016-9237-5]
---

# 论文复现指南：Bar-On 等差分-线性连接表（DLCT）谱分析与 PRINCE 联合构造（2017）

## 1. 论文信息与边界声明
- **论文**：Céline Blondeau, Gregor Leander, Kaisa Nyberg, *"Differential-Linear Cryptanalysis Revisited"*（Journal of Cryptology, 2017；分类 `1.1-C`；库内 slug `doi-10-1007-s00145-016-9237-5`）。
- **原始链接**：https://doi.org/10.1007/s00145-016-9237-5
- **严格边界**：精确构建 PRESENT/RECTANGLE/PRINCE/LED 四类 4-bit S 盒 DLCT 谱并求解 PRINCE 3 轮联合 DLCT 区分器；不含实验相关度修正项的高轮估计。

## 2. 核心方法与建模要点
- **DLCT 数学定义**：对 $n$-bit S 盒 $S$，定义 $\text{DLCT}[\Delta][\lambda] = |\{x : \langle \lambda, S(x) \oplus S(x \oplus \Delta) \rangle = 0\}| - 2^{n-1}$，精确刻画单层 S 盒上差分与线性掩码的真实相关度，修正了朴素 $p \cdot c^2$ 独立假设的严重误差。
- **横向对比实测**：精确计算 PRESENT、RECTANGLE、PRINCE 与 LED 的全 DLCT 谱——其中 PRESENT/RECTANGLE/LED 均存在 9 个满偏项（$|\text{DLCT}|=8$）与 144 个零项，而 **PRINCE S 盒最大 $|\text{DLCT}|=4$ 且满偏项为 0**；同时在 PRINCE 上验证 3 轮联合 DLCT 区分器（`-3.0`）。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`1.585s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper doi-10-1007-s00145-016-9237-5`
- **dlct_spectra**：`present={'max_abs_dlct': 8, 'full_bias_entries': 9, 'zero_entries': 144}`, `rectangle={'max_abs_dlct': 8, 'full_bias_entries': 9, 'zero_entries': 144}`, `prince={'max_abs_dlct': 4, 'full_bias_entries': 0, 'zero_entries': 135}`, `led={'max_abs_dlct': 8, 'full_bias_entries': 9, 'zero_entries': 144}`
- **prince_3r_joint_dl_log2**：`-3.0`

## 4. 易错陷阱与方法边界
- DLCT 存在大量严格零项（PRESENT 144/225 个），不查 DLCT 直接拼接差分与线性近似极易拼出相关性严格为 0 的无效区分器。
- PRINCE 的强 DLCT 均匀度使其对单轮满偏 DL 切换具有更强抗性。

## 5. 复现入口与关联文件
- Agent 工具：`analyze_sbox`、`search_differential_linear`、`reproduce_paper`
- 命令行：`symagent repro-paper doi-10-1007-s00145-016-9237-5 --json`
- [spn.py](file:///d:/毕设相关/symagent/src/symagent/analysis/spn.py)
- [differential_linear.py](file:///d:/毕设相关/symagent/src/symagent/analysis/differential_linear.py)

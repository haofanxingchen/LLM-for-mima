---
name: paper-eprint-2024-250-anemoi-groebner
description: "Paper reproduction playbook for Exploring the Six Worlds of Gröbner Basis Cryptanalysis: Application to Anemoi (2024, eprint-2024-250-anemoi-six-worlds): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, AO-cipher, CICO, Anemoi, Poseidon, algebraic, Groebner, eprint-2024-250-anemoi-six-worlds]
---

# 论文复现指南：算术友好置换代数/CICO 插值分析（Anemoi 六界视角小素域复现）（2024）

## 1. 论文信息与边界声明
- **论文**：Katharina Koschatko, Reinhard Lüftenegger, Christian Rechberger, *"Exploring the Six Worlds of Gröbner Basis Cryptanalysis: Application to Anemoi"*（IACR ToSC 2024 / ePrint 2024/250, 2024；分类 `1.1-F`；库内 slug `eprint-2024-250-anemoi-six-worlds`）。
- **原始链接**：https://eprint.iacr.org/2024/250
- **严格边界**：在小素域 F_257 玩具 Hades/Poseidon 置换上实测一元 CICO 插值次数增长并独立核验全部原像根；非大素域 Anemoi 多变量 Gröbner 基（F4/F5）求解。

## 2. 核心方法与建模要点
- **核心思想**：面向 ZK 的算术友好（Arithmetization-Oriented, AO）置换（如 Anemoi / Poseidon / Hades）运行在大素域 $\mathbb{F}_p$ 上，采用低次幂函数 $x^\alpha$。其 CICO（Constrained-Input Constrained-Output）代数攻击复杂度由方程组次数增长与一元/多元求解界决定。
- **小素域实证**：调用 `ao_cico.interpolate_univariate_cico` 在 $\mathbb{F}_{257}$、$\alpha=3$ 玩具 Hades 置换上精确拉格朗日插值，验证 `(rf=2, rp=1)` 次数为 $3^3=27$（找出并前向验证全部 3 个 CICO 根 `[36, 56, 209]`），增加 1 轮部分轮 `(rf=2, rp=2)` 后次数按理论 $3^4=81$ 增长（验证根 `[225]`）。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`0.007s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper eprint-2024-250-anemoi-six-worlds`
- **f257_rf2_rp1_degree**：`27`
- **f257_rf2_rp1_roots**：`[36, 56, 209]`
- **f257_rf2_rp1_verified**：`True`
- **f257_rf2_rp2_degree**：`81`
- **f257_rf2_rp2_roots**：`[225]`
- **f257_rf2_rp2_verified**：`True`

## 4. 易错陷阱与方法边界
- 小素域一元插值直观展示次数增长规律，但不可直接等同于大素域（$p \approx 2^{255}$）多元 Gröbner 基（F4/F5 + FGLM）的正则度（degree of regularity）界。
- CICO 求出的根必须回代正向置换验证输出分支严格满足目标约束。

## 5. 复现入口与关联文件
- Agent 工具：`reproduce_paper`
- 命令行：`symagent repro-paper eprint-2024-250-anemoi-six-worlds --json`
- [ao_cico.py](file:///d:/毕设相关/symagent/src/symagent/analysis/ao_cico.py)
- [paper_repro_suite.py](file:///d:/毕设相关/symagent/src/symagent/analysis/paper_repro_suite.py)

---
name: paper-eprint-2015-1165-midori64-mitm
description: "Paper reproduction playbook for Meet-in-the-Middle Attacks on Reduced-Round Midori-64 (2015, eprint-2015-1165): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, MIDORI-64, invariant-subspace, weak-key, MITM, Autoguess, eprint-2015-1165]
---

# 论文复现指南：MIDORI-64 弱密钥 2 维不变子空间穷举发现与 MITM 密钥桥（2015）

## 1. 论文信息与边界声明
- **论文**：Li Lin, Wenling Wu, *"Meet-in-the-Middle Attacks on Reduced-Round Midori-64"*（ePrint 2015/1165, 2015；分类 `1.1-G`；库内 slug `eprint-2015-1165`）。
- **原始链接**：https://eprint.iacr.org/2015/1165
- **严格边界**：穷举发现 MIDORI-64 S 盒全部 4 个 2 维弱密钥不变陪集（与文献严格一致）、4 轮截断活跃下界与密钥桥最小猜测基；不含 10+ 轮完整 MITM 密钥恢复。

## 2. 核心方法与建模要点
- **著名弱密钥机理**：MIDORI-64 的 4-bit 对合 S 盒 $Sb_0$ 拥有 **10 个不相交置换循环**与 **4 个精确 2 维自不变仿射陪集**（Guo et al., ASIACRYPT 2016），当轮密钥与轮常数落入对应子空间时可构造全轮弱密钥不变子空间区分器；同时其交替轮密钥编排 $K_0 / K_1$ 也便于构造 MITM 密钥桥。
- **复现验证**：(1) 调用 `nextgen_primitives.detect_invariant_subspace('midori')` 穷举全部 65 个 $\mathbb{F}_2^4$ 真子空间，精确检出 4 个 2 维不变陪集与 10 个置换循环；(2) 用 `truncated_diff_search('midori', 4)` 证明 4 轮最小活跃单元为 4；(3) 用 `autoguess` 求解 MIDORI 交替密钥桥（最小猜测基 2）。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`0.05s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper eprint-2015-1165`
- **midori_dim2_invariant_cosets**：`4`
- **midori_sbox_cycles**：`10`
- **midori_4r_trunc_active_cells**：`4`
- **midori_keybridge_min_guesses**：`2`

## 4. 易错陷阱与方法边界
- 单 S 盒存在不变陪集只是必要条件，能否贯穿多轮还取决于线性层 ShuffleCell+MixColumns 与每轮常数的兼容子空间。
- 弱密钥子空间大小决定攻击适用密钥比例，不可表述为全密钥空间攻破。

## 5. 复现入口与关联文件
- Agent 工具：`run_advanced_primitive`、`solve_guess_and_determine`、`reproduce_paper`
- 命令行：`symagent repro-paper eprint-2015-1165 --json`
- [nextgen_primitives.py](file:///d:/毕设相关/symagent/src/symagent/analysis/nextgen_primitives.py)
- [autoguess.py](file:///d:/毕设相关/symagent/src/symagent/analysis/autoguess.py)

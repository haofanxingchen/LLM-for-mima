---
name: paper-2015-piccolo-mitm
description: "Paper reproduction playbook for Meet-in-the-Middle Attacks on Reduced Round Piccolo (2015, doi-10-1007-978-3-319-29078-2-1): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, Piccolo, MITM, Feistel, differential, Autoguess, doi-10-1007-978-3-319-29078-2-1]
---

# 论文复现指南：Piccolo 广义 Feistel 差分特征、S 盒全谱与密钥编排 MITM 桥接（2015）

## 1. 论文信息与边界声明
- **论文**：Mohamed Tolba, Ahmed Abdelkhalek, Amr M. Youssef, *"Meet-in-the-Middle Attacks on Reduced Round Piccolo"*（DOI 10.1007/978-3-319-29078-2_1, 2015；分类 `1.1-G`；库内 slug `doi-10-1007-978-3-319-29078-2-1`）。
- **原始链接**：https://doi.org/10.1007/978-3-319-29078-2_1
- **严格边界**：复现 Piccolo 6 轮差分特征、S 盒全表（DU/FBCT/BCT 不变量）与密钥编排 MITM 桥接求解；不含 14+ 轮完整 Piccolo MITM 攻击。

## 2. 核心方法与建模要点
- **结构特点**：Piccolo 是 64-bit 4 分支广义 Feistel 轻量密码，其 F 函数采用 `S -> M -> S` 双层 SP 结构（分支数 4），配合简单 16-bit 轮密钥重排编排，使其在缩减轮数下面临 MITM 密钥桥与中间匹配攻击。
- **复现步骤**：调用 `piccolo_trail.search(rounds=6, beam_width=6, max_f_queries=256)` 求解并独立验证完整 6 轮差分特征（`-31.0`）；用 `sbox_analyzer.full_sbox_report` 核验 Piccolo S 盒（`DU=4, FBCT=8` 及全部 BCT 不变量）；用 `autoguess` 求取 2 轮密钥桥最小猜测基（`1`）。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`36.771s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper doi-10-1007-978-3-319-29078-2-1`
- **piccolo_6r_diff_log2**：`-31.0`
- **piccolo_sbox_du**：`4`
- **piccolo_sbox_fbct**：`8`
- **piccolo_mitm_min_guesses**：`1`

## 4. 易错陷阱与方法边界
- Piccolo 束搜索若将 `max_f_queries` 设得过小会在中途截断轮数导致 `verify_trail` 轮数不匹配，须留足查询预算。
- Piccolo-80 与 Piccolo-128 的轮密钥重排周期不同，MITM 独立密钥块划分须按具体变体分别建模。

## 5. 复现入口与关联文件
- Agent 工具：`solve_guess_and_determine`、`analyze_sbox`、`reproduce_paper`
- 命令行：`symagent repro-paper doi-10-1007-978-3-319-29078-2-1 --json`
- [piccolo_trail.py](file:///d:/毕设相关/symagent/src/symagent/analysis/piccolo_trail.py)
- [sbox_analyzer.py](file:///d:/毕设相关/symagent/src/symagent/analysis/sbox_analyzer.py)
- [autoguess.py](file:///d:/毕设相关/symagent/src/symagent/analysis/autoguess.py)

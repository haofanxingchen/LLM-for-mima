---
name: paper-eprint-2017-743-gimli-cryptanalysis
description: "Paper reproduction playbook for Cryptanalysis of 22 1/2 rounds of Gimli (2017, eprint-2017-743): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, Gimli, permutation, ARX, BitTrail, CP-SAT, eprint-2017-743]
---

# 论文复现指南：Gimli 384-bit ARX 置换缩减轮 CP-SAT BitTrail 差分分析（2017）

## 1. 论文信息与边界声明
- **论文**：Mike Hamburg, *"Cryptanalysis of 22 1/2 rounds of Gimli"*（ePrint 2017/743, 2017；分类 `1.1-G`；库内 slug `eprint-2017-743`）。
- **原始链接**：https://eprint.iacr.org/2017/743
- **严格边界**：复现 Gimli 置换 2 轮与 3 轮 CP-SAT BitTrail 活跃门差分下界与独立验证；不含 22.5 轮完整内部状态恢复攻击。

## 2. 核心方法与建模要点
- **结构特点**：Gimli 采用 3×4 列的 32-bit SP-box（混合循环移位、按位与/或与异或）以及每 2 轮/4 轮一次的 Small-Swap / Big-Swap，非线性扩散速率在奇偶轮呈周期性跃变。
- **复现结果**：调用 `gimli_trail.search` 分别对 Gimli 2 轮与 3 轮执行 CP-SAT BitTrail 活跃门搜索与独立复核，实测 2 轮活跃门 6 个、3 轮跃升至 13 个，直观验证其列内与跨列扩散规律。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`0.177s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper eprint-2017-743`
- **gimli_2r_active_bits**：`6`
- **gimli_2r_verified**：`True`
- **gimli_3r_active_bits**：`13`
- **gimli_3r_verified**：`True`

## 4. 易错陷阱与方法边界
- Gimli 仅每 4 轮加入一次轮常数（且仅注入第 0 字），滑动/对称性性质高度依赖起始轮序号（`r mod 4`）。
- 活跃比特/门数下界不等价于精确差分概率，须进一步验证所有非线性门条件可同时满足。

## 5. 复现入口与关联文件
- Agent 工具：`reproduce_paper`
- 命令行：`symagent repro-paper eprint-2017-743 --json`
- [gimli_trail.py](file:///d:/毕设相关/symagent/src/symagent/analysis/gimli_trail.py)
- [gimli.py](file:///d:/毕设相关/symagent/src/symagent/ciphers/gimli.py)

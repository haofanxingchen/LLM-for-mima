---
name: paper-cid2017deoxys-tweakey
description: "Paper reproduction playbook for Carlos Cid, Tao Huang, Thomas Peyrin, Yu Sasaki, Ling Song (2017, cid2017deoxys-tweakey) - Tweakable Block Ciphers with Beyond Birthday-Bound Security: MILP Related-Tweakey Analysis of Deoxys-BC"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, DEOXYS-BC, JOLTIK, 1.1-A, cid2017deoxys-tweakey]
---

# 论文复现指南：Tweakable Block Ciphers with Beyond Birthday-Bound Security: MILP Related-Tweakey Analysis of Deoxys-BC（2017）

## 1. 论文信息与边界声明
- **论文**：Carlos Cid, Tao Huang, Thomas Peyrin, Yu Sasaki, Ling Song, *"Tweakable Block Ciphers with Beyond Birthday-Bound Security: MILP Related-Tweakey Analysis of Deoxys-BC"*（IACR ToSC 2017，2017；库内 slug `cid2017deoxys-tweakey`）。
- **原始链接**：https://tosc.iacr.org/index.php/ToSC/article/view/620
- **关联算法**：`deoxys-bc`, `joltik`｜分类：`1.1-A`。
- **严格边界**：Live CP-SAT proof reproducing Cid et al. ToSC 2017 Table 2 exact 4-round Deoxys-BC active S-box bounds (SK=25, TK1=10, TK2=5, TK3=1).

## 2. 论文核心要点
- **核心摘要与技术贡献**：Develops exact MILP models for related-tweakey active S-box bounds and boomerang distinguishers on Deoxys-BC-256 and Deoxys-BC-384.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch21.py::repro_cid2017deoxys_tweakey`（确定性实时计算与自动断言核验）。
- **实测耗时**：`6.116s`（命令：`symagent repro-paper cid2017deoxys-tweakey`）。
- **实测核心指标**：
  - `summary_active_sboxes`: `{'SK': 25, 'TK1': 10, 'TK2': 5, 'TK3': 1}`
  - `matches_tosc2017_table2`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper cid2017deoxys-tweakey
symagent repro-paper cid2017deoxys-tweakey --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch21.py`、`src/symagent/analysis/paper_repro_suite.py`

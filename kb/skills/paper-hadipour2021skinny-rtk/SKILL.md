---
name: paper-hadipour2021skinny-rtk
description: "Paper reproduction playbook for Hosein Hadipour, Nasour Bagheri, Ling Song (2021, hadipour2021skinny-rtk) - Related-Tweakey Boomerang and Impossible-Differential Bounds for SKINNY and ForkSkinny"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SKINNY, FORKSKINNY, 1.1-A, hadipour2021skinny-rtk]
---

# 论文复现指南：Related-Tweakey Boomerang and Impossible-Differential Bounds for SKINNY and ForkSkinny（2021）

## 1. 论文信息与边界声明
- **论文**：Hosein Hadipour, Nasour Bagheri, Ling Song, *"Related-Tweakey Boomerang and Impossible-Differential Bounds for SKINNY and ForkSkinny"*（IACR ToSC 2021，2021；库内 slug `hadipour2021skinny-rtk`）。
- **原始链接**：https://tosc.iacr.org/index.php/ToSC/article/view/8835
- **关联算法**：`skinny`, `forkskinny`｜分类：`1.1-A`。
- **严格边界**：Live CP-SAT proof reproducing SKINNY 5r (SK=12, TK1=3, TK2=1, TK3=0) and ForkSkinny 4r (SK=8, TK1=2, TK2=0, TK3=0) bounds.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Automates related-tweakey boomerang and impossible-differential search across SKINNY-64/128 and ForkSkinny TK1/TK2/TK3.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch21.py::repro_hadipour2021skinny_rtk`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.561s`（命令：`symagent repro-paper hadipour2021skinny-rtk`）。
- **实测核心指标**：
  - `skinny_5r`: `{'SK': 12, 'TK1': 3, 'TK2': 1, 'TK3': 0}`
  - `forkskinny_4r`: `{'SK': 8, 'TK1': 2, 'TK2': 0, 'TK3': 0}`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper hadipour2021skinny-rtk
symagent repro-paper hadipour2021skinny-rtk --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch21.py`、`src/symagent/analysis/paper_repro_suite.py`

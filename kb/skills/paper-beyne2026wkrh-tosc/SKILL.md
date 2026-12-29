---
name: paper-beyne2026wkrh-tosc
description: "Paper reproduction playbook for Tim Beyne, Gregor Leander, Mariia Mutkovina, Ricardo Rodriguez Reveco (2026, beyne2026wkrh-tosc) - A Quasidifferential Analysis of the Wrong-Key Randomization Hypothesis"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, PRESENT, SKINNY, differential, beyne2026wkrh-tosc]
---

# 论文复现指南：A Quasidifferential Analysis of the Wrong-Key Randomization Hypothesis（2026）

## 1. 论文信息与边界声明
- **论文**：Tim Beyne, Gregor Leander, Mariia Mutkovina, Ricardo Rodriguez Reveco, *"A Quasidifferential Analysis of the Wrong-Key Randomization Hypothesis"*（IACR ToSC 2026(3)，2026；库内 slug `beyne2026wkrh-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.a39qdk-ib02a
- **关联算法**：`aes`, `present`, `skinny`｜分类：`differential`。
- **严格边界**：ToSC 2026 Quasidifferential WKRH multi-key sampling experiment

## 2. 论文核心要点
- **核心摘要与技术贡献**：Applies the quasidifferential trail framework to rigorously quantify deviations from the Wrong-Key Randomization Hypothesis (WKRH) in differential key-recovery attacks.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch28.py::repro_beyne2026wkrh_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.095s`（命令：`symagent repro-paper beyne2026wkrh-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `beyne2026wkrh-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Quasidifferential WKRH multi-key sampling verified across 8 independent PRESENT round-key pairs`
  - `metrics`: `{'keys_sampled': 8, 'mean_hits': 0.0, 'max_hits': 0}`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper beyne2026wkrh-tosc
symagent repro-paper beyne2026wkrh-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch28.py`、`src/symagent/analysis/paper_repro_suite.py`

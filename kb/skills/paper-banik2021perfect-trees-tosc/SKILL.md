---
name: paper-banik2021perfect-trees-tosc
description: "Paper reproduction playbook for Subhadeep Banik, Andrea Caforio, Takanori Isobe, Fukang Liu, Willi Meier, Kosei Sakamoto, Santanu Sarkar (2021, banik2021perfect-trees-tosc) - Perfect Trees: Designing Energy-Optimal Symmetric Encryption Primitives"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, PRINCE, MIDORI, GIFT-64, energy-optimal-design, banik2021perfect-trees-tosc]
---

# 论文复现指南：Perfect Trees: Designing Energy-Optimal Symmetric Encryption Primitives（2021）

## 1. 论文信息与边界声明
- **论文**：Subhadeep Banik, Andrea Caforio, Takanori Isobe, Fukang Liu, Willi Meier, Kosei Sakamoto, Santanu Sarkar, *"Perfect Trees: Designing Energy-Optimal Symmetric Encryption Primitives"*（IACR ToSC 2021(4)，2021；库内 slug `banik2021perfect-trees-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2021.i4.36-73
- **关联算法**：`prince`, `midori`, `gift-64`｜分类：`energy-optimal-design`。
- **严格边界**：联动 Engine #47 核算 16 原语 S 盒最小 AND 深度（depth 1..4）能耗与掩码开销层级。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Formulates circuit-depth tree models minimizing energy-per-bit in unrolled lightweight block ciphers, benchmarking PRINCE, Midori, and GIFT energy-security tradeoffs.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch31.py::_repro_banik2021perfect_trees`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper banik2021perfect-trees-tosc`）。
- **实测核心指标**：
  - `verified`: `True`
  - `min_and_depth`: `1`
  - `max_and_depth`: `4`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper banik2021perfect-trees-tosc
symagent repro-paper banik2021perfect-trees-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch31.py`、`src/symagent/analysis/paper_repro_suite.py`

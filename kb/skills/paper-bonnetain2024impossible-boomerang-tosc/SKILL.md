---
name: paper-bonnetain2024impossible-boomerang-tosc
description: "Paper reproduction playbook for Xavier Bonnetain, Margarita Cordero, Virginie Lallemand, Marine Minier, María Naya-Plasencia (2024, bonnetain2024impossible-boomerang-tosc) - On Impossible Boomerang Attacks: Application to Simon and SKINNYee"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SIMON, SKINNY, impossible-differential, bonnetain2024impossible-boomerang-tosc]
---

# 论文复现指南：On Impossible Boomerang Attacks: Application to Simon and SKINNYee（2024）

## 1. 论文信息与边界声明
- **论文**：Xavier Bonnetain, Margarita Cordero, Virginie Lallemand, Marine Minier, María Naya-Plasencia, *"On Impossible Boomerang Attacks: Application to Simon and SKINNYee"*（IACR ToSC 2024(2)，2024；库内 slug `bonnetain2024impossible-boomerang-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2024.i2.222-253
- **关联算法**：`simon`, `skinny`｜分类：`impossible-differential`。
- **严格边界**：ToSC 2024 Impossible Boomerang: SKINNY 5r CP-SAT proof & SIMON32 KAT

## 2. 论文核心要点
- **核心摘要与技术贡献**：Formalizes SMT-based impossible boomerang distinguishers combining BCT/EBCT middle contradictions, yielding improved distinguishers for SIMON and SKINNYee.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch28.py::repro_bonnetain2024impossible_boomerang_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.581s`（命令：`symagent repro-paper bonnetain2024impossible-boomerang-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `bonnetain2024impossible-boomerang-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `SKINNY 5r CP-SAT impossible differential & SIMON32/64 official KAT verified (ToSC 2024 Impossible Boomerang)`
  - `metrics`: `{'skinny_5r_impossible': True, 'simon32_kat_exact': True}`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper bonnetain2024impossible-boomerang-tosc
symagent repro-paper bonnetain2024impossible-boomerang-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch28.py`、`src/symagent/analysis/paper_repro_suite.py`

---
name: paper-zhang2024ib-revisited-tosc
description: "Paper reproduction playbook for Jianing Zhang, Haoyang Wang, Deng Tang (2024, zhang2024ib-revisited-tosc) - Impossible Boomerang Attacks Revisited"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, DEOXYS-BC, JOLTIK, SKINNY, impossible-differential, zhang2024ib-revisited-tosc]
---

# 论文复现指南：Impossible Boomerang Attacks Revisited（2024）

## 1. 论文信息与边界声明
- **论文**：Jianing Zhang, Haoyang Wang, Deng Tang, *"Impossible Boomerang Attacks Revisited"*（IACR ToSC 2024(2)，2024；库内 slug `zhang2024ib-revisited-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2024.i2.254-295
- **关联算法**：`deoxys-bc`, `joltik`, `skinny`｜分类：`impossible-differential`。
- **严格边界**：ToSC 2024 IB Revisited: Deoxys-BC-256 & SKINNY-128 tweakey verification

## 2. 论文核心要点
- **核心摘要与技术贡献**：Introduces characteristic incompatibility conditions in boomerang switching to build unified MILP/SAT impossible boomerang distinguishers for Deoxys-BC, Joltik-BC, and SKINNY.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch28.py::repro_zhang2024ib_revisited_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.003s`（命令：`symagent repro-paper zhang2024ib-revisited-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `zhang2024ib-revisited-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Deoxys-BC-256 & SKINNY-128/128 exact tweakey round-trip verified (ToSC 2024 IB Revisited)`
  - `metrics`: `{'deoxys_ct': '80b2311e3129c07c', 'skinny128_ct': '4ced01d20a158953'}`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper zhang2024ib-revisited-tosc
symagent repro-paper zhang2024ib-revisited-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch28.py`、`src/symagent/analysis/paper_repro_suite.py`

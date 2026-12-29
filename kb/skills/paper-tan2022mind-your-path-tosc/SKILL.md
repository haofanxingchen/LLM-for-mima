---
name: paper-tan2022mind-your-path-tosc
description: "Paper reproduction playbook for Quan Quan Tan, Thomas Peyrin (2022, tan2022mind-your-path-tosc) - Mind Your Path: On (Key) Dependencies in Differential Characteristics"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, GIFT-64, SKINNY, PRESENT, differential-key-dependency, tan2022mind-your-path-tosc]
---

# 论文复现指南：Mind Your Path: On (Key) Dependencies in Differential Characteristics（2022）

## 1. 论文信息与边界声明
- **论文**：Quan Quan Tan, Thomas Peyrin, *"Mind Your Path: On (Key) Dependencies in Differential Characteristics"*（IACR ToSC 2022(4) (Best Paper)，2022；库内 slug `tan2022mind-your-path-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2022.i4.179-207
- **关联算法**：`gift-64`, `skinny`, `present`｜分类：`differential-key-dependency`。
- **严格边界**：在 2 轮 PRESENT S 盒链上枚举检出多条仅对部分轮密钥成立的密钥依赖差分特征，实证 Markov 假设失效。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Demonstrates how round-key schedule dependencies invalidate Markov independence assumptions in automated differential trails and introduces key-dependent SAT/MILP verification constraints.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch30.py::_repro_tan2022mind_your_path`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper tan2022mind-your-path-tosc`）。
- **实测核心指标**：
  - `verified`: `True`
  - `key_dependent_2r_trails_found`: `5`
  - `sample_trail_dx0_dx1_dx2_valid_keys_of_16`: `(1, 3, 1, 4)`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper tan2022mind-your-path-tosc
symagent repro-paper tan2022mind-your-path-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch30.py`、`src/symagent/analysis/paper_repro_suite.py`

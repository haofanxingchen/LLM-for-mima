---
name: paper-banik2020forkskinny-attack
description: "Paper reproduction playbook for Subhadeep Banik, Khashayar Barooti, F. Betül Durak, Serge Vaudenay (2020, banik2020forkskinny-attack) - Cryptanalysis of ForkSkinny"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, FORKSKINNY, SKINNY, 1.1-A, banik2020forkskinny-attack]
---

# 论文复现指南：Cryptanalysis of ForkSkinny（2020）

## 1. 论文信息与边界声明
- **论文**：Subhadeep Banik, Khashayar Barooti, F. Betül Durak, Serge Vaudenay, *"Cryptanalysis of ForkSkinny"*（IACR ToSC 2020(2), pp. 235-259，2020；库内 slug `banik2020forkskinny-attack`）。
- **原始链接**：https://doi.org/10.13154/tosc.v2020.i2.235-259
- **关联算法**：`forkskinny`, `skinny`｜分类：`1.1-A`。
- **严格边界**：Evaluates ForkSkinny-64-192 branch constant weight and underlying SKINNY-64 3-round CP-SAT differential hull.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Presents impossible-differential, meet-in-the-middle, and sibling-branch reconstruction attacks on reduced-round ForkSkinny-64-192 (up to 23/40 rounds in related-tweakey model) and ForkSkinny-128-256.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch19.py::repro_banik2020forkskinny_attack`（确定性实时计算与自动断言核验）。
- **实测耗时**：`2.414s`（命令：`symagent repro-paper banik2020forkskinny-attack`）。
- **实测核心指标**：
  - `branch_const_active_nibbles`: `16`
  - `branch_const_hamming_bits`: `20`
  - `skinny64_3r_min_active_sboxes`: `5`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper banik2020forkskinny-attack
symagent repro-paper banik2020forkskinny-attack --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch19.py`、`src/symagent/analysis/paper_repro_suite.py`

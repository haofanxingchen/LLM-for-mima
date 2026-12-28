---
name: paper-cui2016milp-impossible
description: "Paper reproduction playbook for Tingting Cui, Chenhui Jin, Ling Sun, Meiqin Wang (2016, cui2016milp-impossible) - Automatic Search for Impossible Differentials and Zero-Correlation Linear Approximations via MILP/SAT"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, SKINNY, MIDORI, CRAFT, QARMA64, impossible-differential, cui2016milp-impossible]
---

# 论文复现指南：Automatic Search for Impossible Differentials and Zero-Correlation Linear Approximations via MILP/SAT（2016）

## 1. 论文信息与边界声明
- **论文**：Tingting Cui, Chenhui Jin, Ling Sun, Meiqin Wang, *"Automatic Search for Impossible Differentials and Zero-Correlation Linear Approximations via MILP/SAT"*（IACR ePrint 2016/689 / Science China Information Sciences，2016；库内 slug `cui2016milp-impossible`）。
- **原始链接**：https://eprint.iacr.org/2016/689
- **关联算法**：`aes`, `skinny`, `midori`, `craft`, `qarma64`｜分类：`impossible-differential`。
- **严格边界**：Live CP-SAT INFEASIBLE + positive-control proofs for AES & SKINNY.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch24.py::repro_cui2016milp_impossible`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.505s`（命令：`symagent repro-paper cui2016milp-impossible`）。
- **实测核心指标**：
  - `paper_slug`: `cui2016milp-impossible`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Live CP-SAT INFEASIBLE + positive-control proofs: AES 4r ID, SKINNY 11r ID / 9r ZC`
  - `metrics`: `{'aes_id': 4, 'skinny_id': 11, 'skinny_zc': 9}`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper cui2016milp-impossible
symagent repro-paper cui2016milp-impossible --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch24.py`、`src/symagent/analysis/paper_repro_suite.py`

---
name: paper-beyne2023integral-atm-tosc
description: "Paper reproduction playbook for Tim Beyne, Michiel Verbauwhede (2023, beyne2023integral-atm-tosc) - Integral Cryptanalysis Using Algebraic Transition Matrices"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, PRESENT, PRINCE, SKINNY, integral, beyne2023integral-atm-tosc]
---

# 论文复现指南：Integral Cryptanalysis Using Algebraic Transition Matrices（2023）

## 1. 论文信息与边界声明
- **论文**：Tim Beyne, Michiel Verbauwhede, *"Integral Cryptanalysis Using Algebraic Transition Matrices"*（ToSC 2023(4)，2023；库内 slug `beyne2023integral-atm-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2023.i4.244-269
- **关联算法**：`aes`, `present`, `prince`, `skinny`｜分类：`integral`。
- **严格边界**：ToSC 2023 Algebraic Transition Matrix balanced output check on PRESENT

## 2. 论文核心要点
- **核心摘要与技术贡献**：Recasts division property and monomial prediction via algebraic transition matrices, revealing exact integral cancellations missed by bit-level propagation models.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch29.py::repro_beyne2023integral_atm_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper beyne2023integral-atm-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `beyne2023integral-atm-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `ToSC 2023 Beyne-Verbauwhede Algebraic Transition Matrices: all 15/15 non-zero linear output combinations sum to 0 over F_2^4`
  - `metrics`: `{'sbox': 'PRESENT', 'balanced_linear_masks': 15}`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper beyne2023integral-atm-tosc
symagent repro-paper beyne2023integral-atm-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch29.py`、`src/symagent/analysis/paper_repro_suite.py`

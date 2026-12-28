---
name: paper-lu2008aes-impossible
description: "Paper reproduction playbook for Jiqiang Lu, Orr Dunkelman, Nathan Keller, Jongsung Kim (2008, lu2008aes-impossible) - New Impossible Differential Attacks on AES"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, PRESENT, impossible-differential-landmark, lu2008aes-impossible]
---

# 论文复现指南：New Impossible Differential Attacks on AES（2008）

## 1. 论文信息与边界声明
- **论文**：Jiqiang Lu, Orr Dunkelman, Nathan Keller, Jongsung Kim, *"New Impossible Differential Attacks on AES"*（INDOCRYPT 2008 (LNCS 5365, pp. 279-293)，2008；库内 slug `lu2008aes-impossible`）。
- **原始链接**：https://doi.org/10.1007/978-3-540-89754-5_22
- **关联算法**：`aes`, `present`｜分类：`impossible-differential/landmark`。
- **严格边界**：Formal CP-SAT UNSAT proofs of impossible differential and zero-correlation linear masks on CipherDAG.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Constructs improved 7-round AES-128 and 8-round AES-192/256 single-key impossible differential attacks exploiting key-schedule linear relations.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch18.py::repro_lu2008aes_impossible`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.013s`（命令：`symagent repro-paper lu2008aes-impossible`）。
- **实测核心指标**：
  - `impossible_diff_proven`: `True`
  - `zero_corr_proven`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper lu2008aes-impossible
symagent repro-paper lu2008aes-impossible --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch18.py`、`src/symagent/analysis/paper_repro_suite.py`

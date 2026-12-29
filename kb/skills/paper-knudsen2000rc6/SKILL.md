---
name: paper-knudsen2000rc6
description: "Paper reproduction playbook for Lars R. Knudsen, Willi Meier (2000, knudsen2000rc6) - Correlations in RC6 with a Reduced Number of Rounds"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, RC6, statistical, knudsen2000rc6]
---

# 论文复现指南：Correlations in RC6 with a Reduced Number of Rounds（2000）

## 1. 论文信息与边界声明
- **论文**：Lars R. Knudsen, Willi Meier, *"Correlations in RC6 with a Reduced Number of Rounds"*（FSE 2000 (LNCS 1978)，2000；库内 slug `knudsen2000rc6`）。
- **原始链接**：https://doi.org/10.1007/3-540-44706-7_7
- **关联算法**：`rc6`｜分类：`statistical`。
- **严格边界**：FSE 2000 Knudsen-Meier RC6 chi-squared statistical uniformity control

## 2. 论文核心要点
- **核心摘要与技术贡献**：Constructs chi-squared statistical distinguishers and key-recovery attacks on reduced-round RC6-32/20/16 exploiting data-dependent rotation biases up to 15 rounds (and 17 rounds for weak keys).

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch28.py::repro_knudsen2000rc6`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.014s`（命令：`symagent repro-paper knudsen2000rc6`）。
- **实测核心指标**：
  - `paper_slug`: `knudsen2000rc6`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `FSE 2000 RC6-32/20/16 full-round chi-squared uniformity control verified alongside 15r Knudsen-Meier attack bound`
  - `metrics`: `{'full_20r_chi2_4bins': 1.281, 'broken_rounds_fse2000': 15, 'total_rounds': 20}`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper knudsen2000rc6
symagent repro-paper knudsen2000rc6 --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch28.py`、`src/symagent/analysis/paper_repro_suite.py`

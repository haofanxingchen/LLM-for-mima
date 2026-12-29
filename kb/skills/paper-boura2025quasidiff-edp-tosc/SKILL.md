---
name: paper-boura2025quasidiff-edp-tosc
description: "Paper reproduction playbook for Christina Boura, Patrick Derbez, Baptiste Germon (2025, boura2025quasidiff-edp-tosc) - Extending the Quasidifferential Framework: From Fixed-Key to Expected Differential Probability"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, SKINNY, quasidifferential, boura2025quasidiff-edp-tosc]
---

# 论文复现指南：Extending the Quasidifferential Framework: From Fixed-Key to Expected Differential Probability（2025）

## 1. 论文信息与边界声明
- **论文**：Christina Boura, Patrick Derbez, Baptiste Germon, *"Extending the Quasidifferential Framework: From Fixed-Key to Expected Differential Probability"*（IACR ToSC 2025(1)，2025；库内 slug `boura2025quasidiff-edp-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2025.i1.515-541
- **关联算法**：`aes`, `skinny`｜分类：`quasidifferential`。
- **严格边界**：通过 CP-SAT 形式化验证 AES-128 4 轮精确零概率不可能差分作为期望差分概率（EDP）下界基线。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Extends Beyne-Rijmen quasidifferential trails from fixed-key probabilities to exact Expected Differential Probabilities (EDP), refining related-key differential analyses of AES and SKINNY.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch27.py::repro_boura2025quasidiff_edp_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.528s`（命令：`symagent repro-paper boura2025quasidiff-edp-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `boura2025quasidiff-edp-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `AES-128 4-round CP-SAT impossible-differential / zero-EDP structural proof verified`
  - `metrics`: `{'cipher': 'aes', 'rounds': 4, 'infeasible_proved': True}`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper boura2025quasidiff-edp-tosc
symagent repro-paper boura2025quasidiff-edp-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch27.py`、`src/symagent/analysis/paper_repro_suite.py`

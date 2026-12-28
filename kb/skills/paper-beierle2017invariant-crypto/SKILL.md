---
name: paper-beierle2017invariant-crypto
description: "Paper reproduction playbook for Christof Beierle, Anne Canteaut, Gregor Leander, Yann Rotella (2017, beierle2017invariant-crypto) - Proving Resistance Against Invariant Attacks: How to Choose the Round Constants"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, MIDORI, SKINNY, PRINCE, nonlinear-invariant, beierle2017invariant-crypto]
---

# 论文复现指南：Proving Resistance Against Invariant Attacks: How to Choose the Round Constants（2017）

## 1. 论文信息与边界声明
- **论文**：Christof Beierle, Anne Canteaut, Gregor Leander, Yann Rotella, *"Proving Resistance Against Invariant Attacks: How to Choose the Round Constants"*（CRYPTO 2017 (LNCS 10402)，2017；库内 slug `beierle2017invariant-crypto`）。
- **原始链接**：https://doi.org/10.1007/978-3-319-63715-0_22
- **关联算法**：`midori`, `skinny`, `prince`｜分类：`nonlinear-invariant`。
- **严格边界**：Random-key negative control collapsing MIDORI-64 invariant to ~0.50.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch25.py::repro_beierle2017invariant_crypto`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.584s`（命令：`symagent repro-paper beierle2017invariant-crypto`）。
- **实测核心指标**：
  - `paper_slug`: `beierle2017invariant-crypto`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Verified key/round-constant outside LS(g) collapses quadratic invariant to ~0.50`
  - `metrics`: `{'random_key_ratio': 0.475}`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper beierle2017invariant-crypto
symagent repro-paper beierle2017invariant-crypto --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch25.py`、`src/symagent/analysis/paper_repro_suite.py`

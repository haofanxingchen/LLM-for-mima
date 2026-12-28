---
name: paper-ashur2018morus-linear
description: "Paper reproduction playbook for Tomer Ashur, Maria Eichlseder, Martin M. Lauridsen, Gaëtan Leurent, Brice Minaud, Yann Rotella, Yu Sasaki, Benoît Viguier (2018, ashur2018morus-linear) - Cryptanalysis of MORUS"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, MORUS, linear-aead, ashur2018morus-linear]
---

# 论文复现指南：Cryptanalysis of MORUS（2018）

## 1. 论文信息与边界声明
- **论文**：Tomer Ashur, Maria Eichlseder, Martin M. Lauridsen, Gaëtan Leurent, Brice Minaud, Yann Rotella, Yu Sasaki, Benoît Viguier, *"Cryptanalysis of MORUS"*（ASIACRYPT 2018 (LNCS 11273, pp. 35-64)，2018；库内 slug `ashur2018morus-linear`）。
- **原始链接**：https://eprint.iacr.org/2018/464
- **关联算法**：`morus`｜分类：`linear/aead`。
- **严格边界**：Empirical verification of MORUS-1280 quadratic AND-gate linear correlation (+0.5 per active gate) and exact 64-bit word rotational invariance underlying Ashur et al. ASIACRYPT 2018 2^-76 full-round distinguisher.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Discovers key-independent rotational-invariant linear correlations in full MORUS-1280 (correlation 2^-76, breaking the 256-bit security claim of MORUS-1280-256 in 2^152 data/time) and 10/16-step nonce-misuse key recovery.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch15.py::repro_ashur2018morus_linear`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.047s`（命令：`symagent repro-paper ashur2018morus-linear`）。
- **实测核心指标**：
  - `single_and_step_empirical_corr`: `0.5007`
  - `expected_corr`: `0.5`
  - `rotational_invariance_preserved`: `True`
  - `paper_full_morus1280_corr_log2`: `-76`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- MORUS-1280 的全轮线性相关 2^-76（Ashur et al. ASIACRYPT 2018）仅破坏 MORUS-1280-256 的 256 位安全宣称（T=D=2^152 < 2^256），并未在 128 位安全界下攻破 MORUS-1280-128。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper ashur2018morus-linear
symagent repro-paper ashur2018morus-linear --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch15.py`、`src/symagent/analysis/paper_repro_suite.py`

---
name: paper-steiner2024arion-groebner
description: "Paper reproduction playbook for Matthias Johann Steiner (2024, steiner2024arion-groebner) - Zero-Dimensional Groebner Basis and CICO Security Analysis of ArionHash"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, ARION, 1.3-F, steiner2024arion-groebner]
---

# 论文复现指南：Zero-Dimensional Groebner Basis and CICO Security Analysis of ArionHash（2024）

## 1. 论文信息与边界声明
- **论文**：Matthias Johann Steiner, *"Zero-Dimensional Groebner Basis and CICO Security Analysis of ArionHash"*（IACR ePrint 2024/597，2024；库内 slug `steiner2024arion-groebner`）。
- **原始链接**：https://eprint.iacr.org/2024/597
- **关联算法**：`arion`｜分类：`1.3-F`。
- **严格边界**：Verifies exact inverse power exponent x^(1/121) mod Goldilocks_P bit-length saturation and runs AO/ZK CICO Groebner matrix.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Derives exact degree-of-regularity and Macaulay matrix bounds for CICO Gröbner basis attacks against reduced-round ArionHash (up to 3/6 rounds).

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch21.py::repro_steiner2024arion_groebner`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.013s`（命令：`symagent repro-paper steiner2024arion-groebner`）。
- **实测核心指标**：
  - `e2_bit_length`: `63`
  - `inverse_power_exact`: `True`
  - `ao_matrix_verified`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- Arion / ArionHash (CCS 2023) 的广义三角动力系统（GTDS）须保证二次多项式 g_i(sigma) 在素域 F_p 上无根（不可约，例如利用 Goldilocks 二次非剩余 7），且末分支逆幂指数 d2 须与 p-1 互素方可确保置换严格双射。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper steiner2024arion-groebner
symagent repro-paper steiner2024arion-groebner --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch21.py`、`src/symagent/analysis/paper_repro_suite.py`

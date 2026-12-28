---
name: paper-matsui1992feal-linear
description: "Paper reproduction playbook for Mitsuru Matsui, Atsuhiro Yamagishi (1992, matsui1992feal-linear) - A New Method for Known Plaintext Attack of FEAL Cipher"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, FEAL, linear-landmark, matsui1992feal-linear]
---

# 论文复现指南：A New Method for Known Plaintext Attack of FEAL Cipher（1992）

## 1. 论文信息与边界声明
- **论文**：Mitsuru Matsui, Atsuhiro Yamagishi, *"A New Method for Known Plaintext Attack of FEAL Cipher"*（EUROCRYPT 1992 (LNCS 658, pp. 81-91)，1992；库内 slug `matsui1992feal-linear`）。
- **原始链接**：https://doi.org/10.1007/3-540-47555-9_7
- **关联算法**：`feal`｜分类：`linear/landmark`。
- **严格边界**：Live exhaustive proof of Matsui & Yamagishi's EUROCRYPT 1992 exact prob-1 bit-2 linear equations on S0, S1, and FEAL f-function.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Origin of Linear Cryptanalysis: introduces linear approximations of modular-addition S0/S1 boxes to recover full FEAL-4 keys from 5 known plaintexts and full FEAL-8 keys from 2^15 known plaintexts.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch16.py::repro_matsui1992feal_linear`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.05s`（命令：`symagent repro-paper matsui1992feal-linear`）。
- **实测核心指标**：
  - `s0_bit2_exact_linear_65536`: `65536`
  - `s1_bit2_exact_linear_65536`: `65536`
  - `feal_f_exact_linear_approximation`: `2048/2048`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- FEAL-4/FEAL-8 的 f 函数末步旋转 2 位且带 0/1 进位常量 (S0/S1)，历史线性与差分破译对端序与初始/终末白化异或顺序极为敏感。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper matsui1992feal-linear
symagent repro-paper matsui1992feal-linear --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch16.py`、`src/symagent/analysis/paper_repro_suite.py`

---
name: paper-goudarzi2020pyjamask
description: "Paper reproduction playbook for Dahmun Goudarzi, Jérémy Jean, Stefan Kölbl, Thomas Peyrin, Matthieu Rivain, Yu Sasaki, Siang Meng Sim (2020, goudarzi2020pyjamask) - Pyjamask: Masking-Friendly Lightweight Block Cipher"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, PYJAMASK, 2.2-K, goudarzi2020pyjamask]
---

# 论文复现指南：Pyjamask: Masking-Friendly Lightweight Block Cipher（2020）

## 1. 论文信息与边界声明
- **论文**：Dahmun Goudarzi, Jérémy Jean, Stefan Kölbl, Thomas Peyrin, Matthieu Rivain, Yu Sasaki, Siang Meng Sim, *"Pyjamask: Masking-Friendly Lightweight Block Cipher"*（IACR ToSC 2020(S1), pp. 31-59，2020；库内 slug `goudarzi2020pyjamask`）。
- **原始链接**：https://doi.org/10.13154/tosc.v2020.iS1.31-59
- **关联算法**：`pyjamask`｜分类：`2.2-K`。
- **严格边界**：Extracts Pyjamask-128 4-AND bitsliced S-box (DU=4) and verifies exact GF(2) inverses of all four 32x32 circulant matrices M0..M3.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Introduces Pyjamask-128 and Pyjamask-96 (NIST LWC Round 2), engineered for minimal AND-gate count (4 ANDs per 4-bit bitsliced S-box) paired with four dense 32x32 circulant binary diffusion matrices for low-cost higher-order masking.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch19.py::repro_goudarzi2020pyjamask`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.002s`（命令：`symagent repro-paper goudarzi2020pyjamask`）。
- **实测核心指标**：
  - `sbox4_table`: `[2, 13, 3, 9, 7, 11, 10, 6, 14, 0, 15, 4, 8, 5, 1, 12]`
  - `sbox4_du`: `4`
  - `sbox4_nl`: `4.0`
  - `all_4_circulant_32x32_inverses_exact`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper goudarzi2020pyjamask
symagent repro-paper goudarzi2020pyjamask --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch19.py`、`src/symagent/analysis/paper_repro_suite.py`

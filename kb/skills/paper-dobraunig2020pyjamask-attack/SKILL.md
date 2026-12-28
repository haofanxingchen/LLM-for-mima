---
name: paper-dobraunig2020pyjamask-attack
description: "Paper reproduction playbook for Christoph Dobraunig, Maria Eichlseder, Florian Mendel, Martin Schläffer (2020, dobraunig2020pyjamask-attack) - Cryptanalysis of Round-Reduced Pyjamask"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, PYJAMASK, 1.1-A, dobraunig2020pyjamask-attack]
---

# 论文复现指南：Cryptanalysis of Round-Reduced Pyjamask（2020）

## 1. 论文信息与边界声明
- **论文**：Christoph Dobraunig, Maria Eichlseder, Florian Mendel, Martin Schläffer, *"Cryptanalysis of Round-Reduced Pyjamask"*（NIST Lightweight Cryptography Workshop 2020 / ePrint 2020/1191，2020；库内 slug `dobraunig2020pyjamask-attack`）。
- **原始链接**：https://eprint.iacr.org/2020/1191
- **关联算法**：`pyjamask`｜分类：`1.1-A`。
- **严格边界**：Measures Pyjamask-128 round-by-round 1-bit avalanche saturation across 1, 2, 3, 7, and 14 rounds.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Evaluates differential, linear, and truncated/integral distinguishers on Pyjamask-128, demonstrating key-recovery attacks up to 7 out of 14 rounds while confirming strong diffusion from the 32x32 circulant linear layer.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch19.py::repro_dobraunig2020pyjamask_attack`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.005s`（命令：`symagent repro-paper dobraunig2020pyjamask-attack`）。
- **实测核心指标**：
  - `avalanche_by_round_bits`: `{'1r': 46, '2r': 61, '3r': 68, '7r': 70, '14r': 58}`
  - `fast_diffusion_by_3r`: `True`
  - `full_14r_saturated`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper dobraunig2020pyjamask-attack
symagent repro-paper dobraunig2020pyjamask-attack --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch19.py`、`src/symagent/analysis/paper_repro_suite.py`

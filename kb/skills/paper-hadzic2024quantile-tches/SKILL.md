---
name: paper-hadzic2024quantile-tches
description: "Paper reproduction playbook for Vedad Hadžić, Gaëtan Cassiers, Robert Primas, Stefan Mangard, Roderick Bloem (2024, hadzic2024quantile-tches) - Quantile: Quantifying Information Leakage"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, PRINCE, PRESENT, side-channel-verification, hadzic2024quantile-tches]
---

# 论文复现指南：Quantile: Quantifying Information Leakage（2024）

## 1. 论文信息与边界声明
- **论文**：Vedad Hadžić, Gaëtan Cassiers, Robert Primas, Stefan Mangard, Roderick Bloem, *"Quantile: Quantifying Information Leakage"*（IACR TCHES 2024(1)，2024；库内 slug `hadzic2024quantile-tches`）。
- **原始链接**：https://doi.org/10.46586/tches.v2024.i1.433-456
- **关联算法**：`aes`, `prince`, `present`｜分类：`side-channel-verification`。
- **严格边界**：精确计算 AES S 盒汉明重量泄露的定量香农互信息 2.5442 bits 与剩余熵 5.4558 bits。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Presents Quantile, a formal tool that computes quantitative mutual-information and worst-case probing leakage bounds for masked hardware circuits of AES and PRINCE.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch32.py::_repro_hadzic2024quantile`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper hadzic2024quantile-tches`）。
- **实测核心指标**：
  - `verified`: `True`
  - `aes_sbox_hw_leakage_bits`: `2.5442`
  - `remaining_entropy_bits`: `5.4558`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper hadzic2024quantile-tches
symagent repro-paper hadzic2024quantile-tches --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch32.py`、`src/symagent/analysis/paper_repro_suite.py`

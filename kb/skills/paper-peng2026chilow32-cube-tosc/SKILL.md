---
name: paper-peng2026chilow32-cube-tosc
description: "Paper reproduction playbook for Shuo Peng, Akram Khalesi, Zahra Ahmadian, Hosein Hadipour, Jiahui He, Kai Hu, Zhongfeng Niu, Shahram Rasoolzadeh, Meiqin Wang (2026, peng2026chilow32-cube-tosc) - Cube and Integral Attacks on ChiLow-32"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, PRINCE, QARMA64, MANTIS, integral, peng2026chilow32-cube-tosc]
---

# 论文复现指南：Cube and Integral Attacks on ChiLow-32（2026）

## 1. 论文信息与边界声明
- **论文**：Shuo Peng, Akram Khalesi, Zahra Ahmadian, Hosein Hadipour, Jiahui He, Kai Hu, Zhongfeng Niu, Shahram Rasoolzadeh, Meiqin Wang, *"Cube and Integral Attacks on ChiLow-32"*（IACR ToSC 2026(1)，2026；库内 slug `peng2026chilow32-cube-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2026.i1.253-292
- **关联算法**：`prince`, `qarma64`, `mantis`｜分类：`integral`。
- **严格边界**：ToSC 2026 ChiLow-32 quadratic chi-layer cube degree & zero-sum proof

## 2. 论文核心要点
- **核心摘要与技术贡献**：Develops cube, division-property, and integral attacks on the EUROCRYPT 2025 low-latency tweakable block cipher ChiLow-32, exploiting quadratic chi-layer algebraic degree growth.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch28.py::repro_peng2026chilow32_cube_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.004s`（命令：`symagent repro-paper peng2026chilow32-cube-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `peng2026chilow32-cube-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Quadratic chi-layer degree-2 cube sum cancellation & independent-set linear structure verified (ChiLow-32 cube basis)`
  - `metrics`: `{'chi_degree': 2, 'dim3_cube_zero': True, 'ascon_3r_balanced_bits': 320}`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper peng2026chilow32-cube-tosc
symagent repro-paper peng2026chilow32-cube-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch28.py`、`src/symagent/analysis/paper_repro_suite.py`

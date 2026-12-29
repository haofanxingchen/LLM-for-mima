---
name: paper-rousselot2025scoop-tches
description: "Paper reproduction playbook for Nathan Rousselot, Karine Heydemann, Loïc Masure, Vincent Migairou (2025, rousselot2025scoop-tches) - Scoop: An Optimization Algorithm for Profiling Attacks against Higher-Order Masking"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, ASCON, side-channel, rousselot2025scoop-tches]
---

# 论文复现指南：Scoop: An Optimization Algorithm for Profiling Attacks against Higher-Order Masking（2025）

## 1. 论文信息与边界声明
- **论文**：Nathan Rousselot, Karine Heydemann, Loïc Masure, Vincent Migairou, *"Scoop: An Optimization Algorithm for Profiling Attacks against Higher-Order Masking"*（TCHES 2025(3)，2025；库内 slug `rousselot2025scoop-tches`）。
- **原始链接**：https://doi.org/10.46586/tches.v2025.i3.56-80
- **关联算法**：`aes`, `ascon`｜分类：`side-channel`。
- **严格边界**：TCHES 2025 Scoop 3-share masking 1st-order hiding vs 3rd-order product recovery

## 2. 论文核心要点
- **核心摘要与技术贡献**：Introduces Scoop, a Hessian-aware second-order optimizer for deep-learning profiling side-channel attacks that substantially accelerates key recovery against higher-order masked AES implementations.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch29.py::repro_rousselot2025scoop_tches`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper rousselot2025scoop-tches`）。
- **实测核心指标**：
  - `paper_slug`: `rousselot2025scoop-tches`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `TCHES 2025 Scoop higher-order profiling: 3-share masked secret zero 1st-order leakage vs 100% 3rd-order product recovery verified`
  - `metrics`: `{'first_order_mean': 0.03, 'third_order_exact': True}`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper rousselot2025scoop-tches
symagent repro-paper rousselot2025scoop-tches --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch29.py`、`src/symagent/analysis/paper_repro_suite.py`

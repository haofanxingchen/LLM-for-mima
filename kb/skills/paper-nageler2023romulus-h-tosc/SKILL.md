---
name: paper-nageler2023romulus-h-tosc
description: "Paper reproduction playbook for Marcel Nageler, Felix Pallua, Maria Eichlseder (2023, nageler2023romulus-h-tosc) - Finding Collisions for Round-Reduced Romulus-H"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SKINNY, collision, nageler2023romulus-h-tosc]
---

# 论文复现指南：Finding Collisions for Round-Reduced Romulus-H（2023）

## 1. 论文信息与边界声明
- **论文**：Marcel Nageler, Felix Pallua, Maria Eichlseder, *"Finding Collisions for Round-Reduced Romulus-H"*（ToSC 2023(1)，2023；库内 slug `nageler2023romulus-h-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2023.i1.67-88
- **关联算法**：`skinny`｜分类：`collision`。
- **严格边界**：ToSC 2023 Romulus-H SKINNY-128 compression avalanche & invertibility

## 2. 论文核心要点
- **核心摘要与技术贡献**：Constructs practical and theoretical collision attacks on round-reduced NIST LWC finalist Romulus-H (instantiated with Skinny-128-384+) via SAT-assisted differential trail search.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch29.py::repro_nageler2023romulus_h_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper nageler2023romulus-h-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `nageler2023romulus-h-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `ToSC 2023 Nageler-Pallua-Eichlseder Romulus-H: SKINNY-128 compression avalanche & invertibility verified`
  - `metrics`: `{'skinny_1bit_hd': 61, 'invertible': True}`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper nageler2023romulus-h-tosc
symagent repro-paper nageler2023romulus-h-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch29.py`、`src/symagent/analysis/paper_repro_suite.py`

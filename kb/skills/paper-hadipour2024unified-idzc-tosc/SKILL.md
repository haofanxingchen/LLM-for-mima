---
name: paper-hadipour2024unified-idzc-tosc
description: "Paper reproduction playbook for Hosein Hadipour, Sadegh Sadeghi, Maria Eichlseder (2024, hadipour2024unified-idzc-tosc) - Improved Search for Integral, Impossible-Differential and Zero-Correlation Attacks"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SKINNY, WARP, AES, LBLOCK, impossible-differential, hadipour2024unified-idzc-tosc]
---

# 论文复现指南：Improved Search for Integral, Impossible-Differential and Zero-Correlation Attacks（2024）

## 1. 论文信息与边界声明
- **论文**：Hosein Hadipour, Sadegh Sadeghi, Maria Eichlseder, *"Improved Search for Integral, Impossible-Differential and Zero-Correlation Attacks"*（ToSC 2024(1)，2024；库内 slug `hadipour2024unified-idzc-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2024.i1.234-325
- **关联算法**：`skinny`, `warp`, `aes`, `lblock`｜分类：`impossible-differential`。
- **严格边界**：ToSC 2024 unified ID/ZC proof matrix across AES, SKINNY, LBLOCK, WARP

## 2. 论文核心要点
- **核心摘要与技术贡献**：Unifies key-recovery optimization for impossible-differential, zero-correlation linear, and integral attacks inside a single CP/MILP solver, breaking new round records across SKINNY, WARP, and ForkSkinny.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch29.py::repro_hadipour2024unified_idzc_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`2.904s`（命令：`symagent repro-paper hadipour2024unified-idzc-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `hadipour2024unified-idzc-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `ToSC 2024 Hadipour-Sadeghi-Eichlseder unified ID/ZC/Integral framework verified live across AES(4r), SKINNY(11r), LBLOCK(14r), WARP(21r)`
  - `metrics`: `{'proven_ciphers': ['aes', 'skinny', 'lblock', 'warp'], 'all_verified': True}`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper hadipour2024unified-idzc-tosc
symagent repro-paper hadipour2024unified-idzc-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch29.py`、`src/symagent/analysis/paper_repro_suite.py`

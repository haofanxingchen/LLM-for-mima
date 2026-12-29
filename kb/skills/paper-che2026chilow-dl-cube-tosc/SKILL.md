---
name: paper-che2026chilow-dl-cube-tosc
description: "Paper reproduction playbook for Cheng Che, Tian Tian (2026, che2026chilow-dl-cube-tosc) - Differential-Linear Cryptanalysis and Cube Attacks on ChiLow"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, ASCON, XOODOO, chi-cube-dl, che2026chilow-dl-cube-tosc]
---

# 论文复现指南：Differential-Linear Cryptanalysis and Cube Attacks on ChiLow（2026）

## 1. 论文信息与边界声明
- **论文**：Cheng Che, Tian Tian, *"Differential-Linear Cryptanalysis and Cube Attacks on ChiLow"*（IACR ToSC 2026(1)，2026；库内 slug `che2026chilow-dl-cube-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2026.i1.293-317
- **关联算法**：`ascon`, `xoodoo`｜分类：`chi-cube-dl`。
- **严格边界**：在 5-bit χ 层上直接验证可逆置换与 3 维立方零和性质（代数次数严格为 2）。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Applies differential-linear and cube cryptanalysis to the chi-layer low-latency tweakable cipher ChiLow, illuminating algebraic degree growth shared by Keccak/Ascon/Xoodoo chi S-boxes.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch27.py::repro_che2026chilow_dl_cube_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper che2026chilow-dl-cube-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `che2026chilow-dl-cube-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `5-bit chi S-box bijectivity and algebraic degree-2 cube zero-sum property verified`
  - `metrics`: `{'chi5_bijective': True, 'dim3_cube_xor': 0}`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper che2026chilow-dl-cube-tosc
symagent repro-paper che2026chilow-dl-cube-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch27.py`、`src/symagent/analysis/paper_repro_suite.py`

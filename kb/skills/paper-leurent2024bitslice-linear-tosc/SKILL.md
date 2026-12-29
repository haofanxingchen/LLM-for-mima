---
name: paper-leurent2024bitslice-linear-tosc
description: "Paper reproduction playbook for Gaëtan Leurent, Clara Pernot (2024, leurent2024bitslice-linear-tosc) - Design of a Linear Layer Optimised for Bitsliced 32-bit Implementation"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, SERPENT, SPOOK, PYJAMASK, linear, leurent2024bitslice-linear-tosc]
---

# 论文复现指南：Design of a Linear Layer Optimised for Bitsliced 32-bit Implementation（2024）

## 1. 论文信息与边界声明
- **论文**：Gaëtan Leurent, Clara Pernot, *"Design of a Linear Layer Optimised for Bitsliced 32-bit Implementation"*（IACR ToSC 2024(1)，2024；库内 slug `leurent2024bitslice-linear-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2024.i1.441-458
- **关联算法**：`aes`, `serpent`, `spook`, `pyjamask`｜分类：`linear`。
- **严格边界**：ToSC 2024 32-bit bitsliced linear layer minimum diffusion weight check

## 2. 论文核心要点
- **核心摘要与技术贡献**：Constructs high-branch-number linear diffusion layers tailored to 32-bit bitsliced software execution with minimal XOR/rotation gate count and verified MILP active S-box bounds.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch28.py::repro_leurent2024bitslice_linear_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper leurent2024bitslice-linear-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `leurent2024bitslice-linear-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `32-bit bitsliced linear layer minimum single-bit diffusion weight verified live`
  - `metrics`: `{'single_bit_output_hw': 7, 'word_bits': 32}`

## 4. 复现注意事项与易错陷阱
- Spook/Clyde-128 (ToSC 2020) 采用 4-AND 比特切片 4-bit S 盒与 64 位双字 L-box，每步包含 2 轮 S-box+L-box 与 1 次 Tweakey 注入，适合一阶/高阶掩码防侧信道实现。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper leurent2024bitslice-linear-tosc
symagent repro-paper leurent2024bitslice-linear-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch28.py`、`src/symagent/analysis/paper_repro_suite.py`

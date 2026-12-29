---
name: paper-gigerl2024aes-mask2-tches
description: "Paper reproduction playbook for Barbara Gigerl, Franz Klug, Stefan Mangard, Florian Mendel, Robert Primas (2024, gigerl2024aes-mask2-tches) - Smooth Passage with the Guards: Second-Order Hardware Masking of the AES"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, side-channel, gigerl2024aes-mask2-tches]
---

# 论文复现指南：Smooth Passage with the Guards: Second-Order Hardware Masking of the AES（2024）

## 1. 论文信息与边界声明
- **论文**：Barbara Gigerl, Franz Klug, Stefan Mangard, Florian Mendel, Robert Primas, *"Smooth Passage with the Guards: Second-Order Hardware Masking of the AES"*（TCHES 2024(1)，2024；库内 slug `gigerl2024aes-mask2-tches`）。
- **原始链接**：https://doi.org/10.46586/tches.v2024.i1.309-335
- **关联算法**：`aes`｜分类：`side-channel`。
- **严格边界**：TCHES 2024 2nd-order 3-share masked AES GF(2^8) multiplication exact check

## 2. 论文核心要点
- **核心摘要与技术贡献**：Uses changing-of-the-guards randomness recycling to realize low-area second-order glitch-extended probing-secure hardware masking of AES without fresh online random bits per S-box.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch29.py::repro_gigerl2024aes_mask2_tches`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.002s`（命令：`symagent repro-paper gigerl2024aes-mask2-tches`）。
- **实测核心指标**：
  - `paper_slug`: `gigerl2024aes-mask2-tches`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `TCHES 2024 Gigerl et al. 2nd-order (3-share) masked AES GF(2^8) multiplier verified exact across 64 random pairs`
  - `metrics`: `{'shares': 3, 'trials_verified': 64, 'exact_recombination': True}`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper gigerl2024aes-mask2-tches
symagent repro-paper gigerl2024aes-mask2-tches --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch29.py`、`src/symagent/analysis/paper_repro_suite.py`

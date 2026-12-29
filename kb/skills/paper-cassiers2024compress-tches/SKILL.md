---
name: paper-cassiers2024compress-tches
description: "Paper reproduction playbook for Gaëtan Cassiers, Barbara Gigerl, Stefan Mangard, Charles Momin, Rishub Nagpal (2024, cassiers2024compress-tches) - Compress: Generate Small and Fast Masked Pipelined Circuits"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, SKINNY, ASCON, side-channel, cassiers2024compress-tches]
---

# 论文复现指南：Compress: Generate Small and Fast Masked Pipelined Circuits（2024）

## 1. 论文信息与边界声明
- **论文**：Gaëtan Cassiers, Barbara Gigerl, Stefan Mangard, Charles Momin, Rishub Nagpal, *"Compress: Generate Small and Fast Masked Pipelined Circuits"*（TCHES 2024(3)，2024；库内 slug `cassiers2024compress-tches`）。
- **原始链接**：https://doi.org/10.46586/tches.v2024.i3.472-499
- **关联算法**：`aes`, `skinny`, `ascon`｜分类：`side-channel`。
- **严格边界**：TCHES 2024 Compress exhaustive 32/32 2-share masked AND gadget proof

## 2. 论文核心要点
- **核心摘要与技术贡献**：Automates synthesis of compact, formally verified glitch-robust pipelined masked hardware circuits for AES, SKINNY, and Ascon via register-stage compression.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch29.py::repro_cassiers2024compress_tches`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper cassiers2024compress-tches`）。
- **实测核心指标**：
  - `paper_slug`: `cassiers2024compress-tches`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `TCHES 2024 Compress masked pipelined circuits: exhaustive 32/32 2-share AND gadget correctness verified`
  - `metrics`: `{'exhaustive_states': 32, 'exact_match': True}`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper cassiers2024compress-tches
symagent repro-paper cassiers2024compress-tches --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch29.py`、`src/symagent/analysis/paper_repro_suite.py`

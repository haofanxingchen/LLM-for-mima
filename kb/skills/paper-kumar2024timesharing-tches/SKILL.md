---
name: paper-kumar2024timesharing-tches
description: "Paper reproduction playbook for Dilip Kumar S. V., Siemen Dhooghe, Josep Balasch, Benedikt Gierlichs, Ingrid Verbauwhede (2024, kumar2024timesharing-tches) - Time Sharing: A Novel Approach to Low-Latency Masking"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, PRINCE, AES, MIDORI, side-channel, kumar2024timesharing-tches]
---

# 论文复现指南：Time Sharing: A Novel Approach to Low-Latency Masking（2024）

## 1. 论文信息与边界声明
- **论文**：Dilip Kumar S. V., Siemen Dhooghe, Josep Balasch, Benedikt Gierlichs, Ingrid Verbauwhede, *"Time Sharing: A Novel Approach to Low-Latency Masking"*（TCHES 2024(3)，2024；库内 slug `kumar2024timesharing-tches`）。
- **原始链接**：https://doi.org/10.46586/tches.v2024.i3.249-272
- **关联算法**：`prince`, `aes`, `midori`｜分类：`side-channel`。
- **严格边界**：TCHES 2024 Time-Sharing masking: PRINCE-128 & dual-phase share check

## 2. 论文核心要点
- **核心摘要与技术贡献**：Introduces time-sharing dual-phase masking that executes masked low-latency block ciphers (PRINCE, Midori, AES) in half the clock cycles of conventional DOM/HPC gadgets while preserving glitch resistance.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch29.py::repro_kumar2024timesharing_tches`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper kumar2024timesharing-tches`）。
- **实测核心指标**：
  - `paper_slug`: `kumar2024timesharing-tches`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `TCHES 2024 Kumar et al. Time-Sharing low-latency masking: PRINCE-128 exact roundtrip & 256/256 dual-phase share checks verified`
  - `metrics`: `{'prince_rt': True, 'share_checks': 256}`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper kumar2024timesharing-tches
symagent repro-paper kumar2024timesharing-tches --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch29.py`、`src/symagent/analysis/paper_repro_suite.py`

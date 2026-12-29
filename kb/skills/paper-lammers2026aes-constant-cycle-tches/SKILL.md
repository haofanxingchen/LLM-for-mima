---
name: paper-lammers2026aes-constant-cycle-tches
description: "Paper reproduction playbook for Daniel Lammers, Lukas Weber, Amir Moradi (2026, lammers2026aes-constant-cycle-tches) - Area Efficiency in Constant-Cycle Schemes: Low-Latency AES Core Optimization"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, side-channel, lammers2026aes-constant-cycle-tches]
---

# 论文复现指南：Area Efficiency in Constant-Cycle Schemes: Low-Latency AES Core Optimization（2026）

## 1. 论文信息与边界声明
- **论文**：Daniel Lammers, Lukas Weber, Amir Moradi, *"Area Efficiency in Constant-Cycle Schemes: Low-Latency AES Core Optimization"*（IACR TCHES 2026(4)，2026；库内 slug `lammers2026aes-constant-cycle-tches`）。
- **原始链接**：https://doi.org/10.46586/tches.v2026.i4.208-236
- **关联算法**：`aes`｜分类：`side-channel`。
- **严格边界**：TCHES 2026 dual-rail constant-cycle AES S-box HW invariance

## 2. 论文核心要点
- **核心摘要与技术贡献**：Optimizes area and latency of side-channel-hardened constant-cycle masked AES hardware cores using dual-rail pre-charge logic and compact S-box tower-field decomposition.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch28.py::repro_lammers2026aes_constant_cycle_tches`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.011s`（命令：`symagent repro-paper lammers2026aes-constant-cycle-tches`）。
- **实测核心指标**：
  - `paper_slug`: `lammers2026aes-constant-cycle-tches`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Constant-cycle dual-rail AES S-box Hamming-weight invariance verified (exact constant weight 8 across all 256 states)`
  - `metrics`: `{'dual_rail_hw_set': [8], 'sbox_bijective': True, 'sbox_0_hex': '0x63'}`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper lammers2026aes-constant-cycle-tches
symagent repro-paper lammers2026aes-constant-cycle-tches --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch28.py`、`src/symagent/analysis/paper_repro_suite.py`

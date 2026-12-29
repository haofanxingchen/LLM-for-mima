---
name: paper-wu2025randfree-mask-tches
description: "Paper reproduction playbook for Lixuan Wu, Yanhong Fan, Weijia Wang, Bart Preneel, Meiqin Wang (2025, wu2025randfree-mask-tches) - Extending Randomness-Free First-Order Masking Schemes and Applications to Masking-Friendly S-boxes"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, PRESENT, GIFT, SKINNY, ASCON, side-channel-masking, wu2025randfree-mask-tches]
---

# 论文复现指南：Extending Randomness-Free First-Order Masking Schemes and Applications to Masking-Friendly S-boxes（2025）

## 1. 论文信息与边界声明
- **论文**：Lixuan Wu, Yanhong Fan, Weijia Wang, Bart Preneel, Meiqin Wang, *"Extending Randomness-Free First-Order Masking Schemes and Applications to Masking-Friendly S-boxes"*（IACR TCHES 2025(1)，2025；库内 slug `wu2025randfree-mask-tches`）。
- **原始链接**：https://doi.org/10.46586/tches.v2025.i1.340-366
- **关联算法**：`present`, `gift`, `skinny`, `ascon`｜分类：`side-channel-masking`。
- **严格边界**：穷举验证 0 实时随机数的 3 份额非完备阈值实现（TI）精确实现 3-bit 二次 Chi 映射。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Generalizes first-order glitch-resistant hardware masking constructions requiring zero online fresh randomness and applies them to lightweight 4-bit and 5-bit masking-friendly S-boxes.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch32.py::_repro_wu2025randfree_mask`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper wu2025randfree-mask-tches`）。
- **实测核心指标**：
  - `verified`: `True`
  - `zero_fresh_randomness_3share_ti_chi_exact`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper wu2025randfree-mask-tches
symagent repro-paper wu2025randfree-mask-tches --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch32.py`、`src/symagent/analysis/paper_repro_suite.py`

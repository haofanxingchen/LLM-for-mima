---
name: paper-shahmirzadi2023cubic-mask-tches
description: "Paper reproduction playbook for Aein Rezaei Shahmirzadi, Siemen Dhooghe, Amir Moradi (2023, shahmirzadi2023cubic-mask-tches) - Low-Latency and Low-Randomness Second-Order Masked Cubic Functions"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, PRESENT, PRINCE, GIFT-64, SKINNY, side-channel-masking, shahmirzadi2023cubic-mask-tches]
---

# 论文复现指南：Low-Latency and Low-Randomness Second-Order Masked Cubic Functions（2023）

## 1. 论文信息与边界声明
- **论文**：Aein Rezaei Shahmirzadi, Siemen Dhooghe, Amir Moradi, *"Low-Latency and Low-Randomness Second-Order Masked Cubic Functions"*（IACR TCHES 2023(1)，2023；库内 slug `shahmirzadi2023cubic-mask-tches`）。
- **原始链接**：https://doi.org/10.46586/tches.v2023.i1.113-152
- **关联算法**：`present`, `prince`, `gift-64`, `skinny`｜分类：`side-channel-masking`。
- **严格边界**：实证三份额 2 阶掩码三次单项式 x*y*z 在 128 组随机份额下 100% 代数重构正确。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Constructs 2nd-order glitch-extended probing-secure masked cubic S-boxes with minimal latency and fresh randomness for lightweight ciphers such as PRESENT, GIFT, PRINCE, and SKINNY.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch31.py::_repro_shahmirzadi2023cubic_mask`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper shahmirzadi2023cubic-mask-tches`）。
- **实测核心指标**：
  - `verified`: `True`
  - `cubic_3share_trials`: `128`
  - `exact_algebraic_correctness`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper shahmirzadi2023cubic-mask-tches
symagent repro-paper shahmirzadi2023cubic-mask-tches --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch31.py`、`src/symagent/analysis/paper_repro_suite.py`

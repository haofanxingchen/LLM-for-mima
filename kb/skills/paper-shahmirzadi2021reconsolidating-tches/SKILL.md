---
name: paper-shahmirzadi2021reconsolidating-tches
description: "Paper reproduction playbook for Aein Rezaei Shahmirzadi, Amir Moradi (2021, shahmirzadi2021reconsolidating-tches) - Re-Consolidating First-Order Masking Schemes - Nullifying Fresh Randomness"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, PRESENT, SKINNY, PRINCE, MIDORI, side-channel-masking, shahmirzadi2021reconsolidating-tches]
---

# 论文复现指南：Re-Consolidating First-Order Masking Schemes - Nullifying Fresh Randomness（2021）

## 1. 论文信息与边界声明
- **论文**：Aein Rezaei Shahmirzadi, Amir Moradi, *"Re-Consolidating First-Order Masking Schemes - Nullifying Fresh Randomness"*（IACR TCHES 2021(1)，2021；库内 slug `shahmirzadi2021reconsolidating-tches`）。
- **原始链接**：https://doi.org/10.46586/tches.v2021.i1.305-342
- **关联算法**：`present`, `skinny`, `prince`, `midori`｜分类：`side-channel-masking`。
- **严格边界**：穷举验证 1 阶 2 份额二次单项式加线性项 (a&b)^c 掩码分解在全 8 种输入组合下严格正确。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Proves conditions enabling randomness-free first-order glitch-resistant masking of 3-bit and 4-bit S-boxes via carefully balanced sharing decompositions.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch32.py::_repro_shahmirzadi2021reconsolidating`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper shahmirzadi2021reconsolidating-tches`）。
- **实测核心指标**：
  - `verified`: `True`
  - `first_order_quadratic_sharing_exact`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper shahmirzadi2021reconsolidating-tches
symagent repro-paper shahmirzadi2021reconsolidating-tches --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch32.py`、`src/symagent/analysis/paper_repro_suite.py`

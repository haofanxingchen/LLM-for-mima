---
name: paper-alexander2023lut-mask3-tches
description: "Paper reproduction playbook for Anju Alexander, Annapurna Valiveti, Srinivas Vivek (2023, alexander2023lut-mask3-tches) - A Faster Third-Order Masking of Lookup Tables"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, SM4, PRESENT, side-channel-masking, alexander2023lut-mask3-tches]
---

# 论文复现指南：A Faster Third-Order Masking of Lookup Tables（2023）

## 1. 论文信息与边界声明
- **论文**：Anju Alexander, Annapurna Valiveti, Srinivas Vivek, *"A Faster Third-Order Masking of Lookup Tables"*（IACR TCHES 2023(1)，2023；库内 slug `alexander2023lut-mask3-tches`）。
- **原始链接**：https://doi.org/10.46586/tches.v2023.i1.538-556
- **关联算法**：`aes`, `sm4`, `present`｜分类：`side-channel-masking`。
- **严格边界**：实证 3 阶（4 份额）布尔掩码查找表重算在 PRESENT 4-bit S 盒全 16 项精确无误。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Improves higher-order table-recomputation masking algorithms for arbitrary S-boxes at 3rd order, reducing online table-generation and fresh randomness costs in software AES/SM4.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch31.py::_repro_alexander2023lut_mask3`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper alexander2023lut-mask3-tches`）。
- **实测核心指标**：
  - `verified`: `True`
  - `third_order_4share_lut_entries_verified`: `16`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper alexander2023lut-mask3-tches
symagent repro-paper alexander2023lut-mask3-tches --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch31.py`、`src/symagent/analysis/paper_repro_suite.py`

---
name: paper-mehrdad2022bigchi-tosc
description: "Paper reproduction playbook for Alireza Mehrdad, Silvia Mella, Lorenzo Grassi, Joan Daemen (2022, mehrdad2022bigchi-tosc) - Differential Trail Search in Cryptographic Primitives with Big-Circle Chi"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, KECCAK, SUBTERRANEAN, XOODOO, differential-trail-search, mehrdad2022bigchi-tosc]
---

# 论文复现指南：Differential Trail Search in Cryptographic Primitives with Big-Circle Chi（2022）

## 1. 论文信息与边界声明
- **论文**：Alireza Mehrdad, Silvia Mella, Lorenzo Grassi, Joan Daemen, *"Differential Trail Search in Cryptographic Primitives with Big-Circle Chi"*（IACR ToSC 2022(2)，2022；库内 slug `mehrdad2022bigchi-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2022.i2.253-288
- **关联算法**：`keccak`, `subterranean`, `xoodoo`｜分类：`differential-trail-search`。
- **严格边界**：验证奇数宽度大环 Chi_9 映射的双射性与单比特输入差分精确权重 2。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Develops tree-search and branch-and-bound algorithms for bounding minimum differential trail weights in permutations employing large cyclic quadratic chi maps such as Subterranean 2.0.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch30.py::_repro_mehrdad2022bigchi`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper mehrdad2022bigchi-tosc`）。
- **实测核心指标**：
  - `verified`: `True`
  - `big_chi_n`: `9`
  - `is_bijective_for_odd_n`: `True`
  - `single_bit_diff_weight`: `2`
  - `distinct_output_diffs_for_dx1`: `4`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper mehrdad2022bigchi-tosc
symagent repro-paper mehrdad2022bigchi-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch30.py`、`src/symagent/analysis/paper_repro_suite.py`

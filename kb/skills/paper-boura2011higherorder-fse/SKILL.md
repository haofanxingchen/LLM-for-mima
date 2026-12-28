---
name: paper-boura2011higherorder-fse
description: "Paper reproduction playbook for Christina Boura, Anne Canteaut, Christophe De Cannière (2011, boura2011higherorder-fse) - Higher-Order Differential Properties of Keccak and Luffa (BCD Algebraic Degree Bound)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SHA3, PRESENT, GIFT, higher-order-differential, boura2011higherorder-fse]
---

# 论文复现指南：Higher-Order Differential Properties of Keccak and Luffa (BCD Algebraic Degree Bound)（2011）

## 1. 论文信息与边界声明
- **论文**：Christina Boura, Anne Canteaut, Christophe De Cannière, *"Higher-Order Differential Properties of Keccak and Luffa (BCD Algebraic Degree Bound)"*（FSE 2011 (LNCS 6733)，2011；库内 slug `boura2011higherorder-fse`）。
- **原始链接**：https://doi.org/10.1007/978-3-642-21702-9_15
- **关联算法**：`sha3`, `present`, `gift`｜分类：`higher-order-differential`。
- **严格边界**：BCD FSE 2011 algebraic degree upper bound on PRESENT-64 S-box.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch25.py::repro_boura2011higherorder_fse`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper boura2011higherorder-fse`）。
- **实测核心指标**：
  - `paper_slug`: `boura2011higherorder-fse`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `BCD FSE 2011 algebraic degree bound verified for PRESENT-64 (deg_4r <= 52 < 63)`
  - `metrics`: `{'present_sbox_degs': [2, 3, 3, 3], 'bcd_degree_seq': [3, 9, 27, 52, 60, 63]}`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper boura2011higherorder-fse
symagent repro-paper boura2011higherorder-fse --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch25.py`、`src/symagent/analysis/paper_repro_suite.py`

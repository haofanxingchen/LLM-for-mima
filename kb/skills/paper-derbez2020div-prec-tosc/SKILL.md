---
name: paper-derbez2020div-prec-tosc
description: "Paper reproduction playbook for Patrick Derbez, Pierre-Alain Fouque (2020, derbez2020div-prec-tosc) - Increasing Precision of Division Property"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SIMON, PRESENT, GIFT-64, AES, division-property, derbez2020div-prec-tosc]
---

# 论文复现指南：Increasing Precision of Division Property（2020）

## 1. 论文信息与边界声明
- **论文**：Patrick Derbez, Pierre-Alain Fouque, *"Increasing Precision of Division Property"*（IACR ToSC 2020(4)，2020；库内 slug `derbez2020div-prec-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2020.i4.173-194
- **关联算法**：`simon`, `present`, `gift-64`, `aes`｜分类：`division-property`。
- **严格边界**：通过 Möbius 变换计算 PRESENT S 盒 4 个坐标函数精确 ANF 代数次数 [2, 3, 3, 3]，印证三子集划分精度增益。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Sharpens bit-based division property propagation via three-subset parity-set tracking and MILP pruning, tightening integral distinguisher bounds on SIMON, PRESENT, and GIFT.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch30.py::_repro_derbez2020div_prec`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper derbez2020div-prec-tosc`）。
- **实测核心指标**：
  - `verified`: `True`
  - `present_sbox_coordinate_degrees`: `[2, 3, 3, 3]`
  - `present_sbox_anf_monomial_counts`: `[4, 7, 8, 8]`
  - `lsb_degree2_precision_gain`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper derbez2020div-prec-tosc
symagent repro-paper derbez2020div-prec-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch30.py`、`src/symagent/analysis/paper_repro_suite.py`

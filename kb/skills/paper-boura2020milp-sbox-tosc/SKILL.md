---
name: paper-boura2020milp-sbox-tosc
description: "Paper reproduction playbook for Christina Boura, Daniel Coggia (2020, boura2020milp-sbox-tosc) - Efficient MILP Modelings for S-boxes and Linear Layers of SPN Ciphers"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, PRESENT, GIFT-64, SKINNY, AES, milp-sbox-modeling, boura2020milp-sbox-tosc]
---

# 论文复现指南：Efficient MILP Modelings for S-boxes and Linear Layers of SPN Ciphers（2020）

## 1. 论文信息与边界声明
- **论文**：Christina Boura, Daniel Coggia, *"Efficient MILP Modelings for S-boxes and Linear Layers of SPN Ciphers"*（IACR ToSC 2020(3)，2020；库内 slug `boura2020milp-sbox-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2020.i3.327-361
- **关联算法**：`present`, `gift-64`, `skinny`, `aes`｜分类：`milp-sbox-modeling`。
- **严格边界**：精确统计 PRESENT 4-bit S 盒 97 条可达差分与 159 条待凸包切割的不可能转换。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Develops compact convex-hull inequality reduction techniques for 4-bit and 8-bit S-box DDT/LAT tables and word-oriented diffusion layers, speeding up exact MILP trail search.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch30.py::_repro_boura2020milp_sbox`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.002s`（命令：`symagent repro-paper boura2020milp-sbox-tosc`）。
- **实测核心指标**：
  - `verified`: `True`
  - `present_sbox_ddt_uniformity`: `4`
  - `possible_ddt_transitions`: `97`
  - `impossible_transitions_to_cut`: `159`
  - `sample_impossible_cut`: `(0, 1)`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper boura2020milp-sbox-tosc
symagent repro-paper boura2020milp-sbox-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch30.py`、`src/symagent/analysis/paper_repro_suite.py`

---
name: paper-dhooghe2024stati-tches
description: "Paper reproduction playbook for Siemen Dhooghe, Artemii Ovchinnikov, Dilara Toprakhisar (2024, dhooghe2024stati-tches) - StaTI: Protecting against Fault Attacks Using Stable Threshold Implementations"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, PRESENT, PRINCE, fault, dhooghe2024stati-tches]
---

# 论文复现指南：StaTI: Protecting against Fault Attacks Using Stable Threshold Implementations（2024）

## 1. 论文信息与边界声明
- **论文**：Siemen Dhooghe, Artemii Ovchinnikov, Dilara Toprakhisar, *"StaTI: Protecting against Fault Attacks Using Stable Threshold Implementations"*（TCHES 2024(1)，2024；库内 slug `dhooghe2024stati-tches`）。
- **原始链接**：https://doi.org/10.46586/tches.v2024.i1.229-263
- **关联算法**：`aes`, `present`, `prince`｜分类：`fault`。
- **严格边界**：TCHES 2024 StaTI fault-protected TI 100/100 single-bit fault detection

## 2. 论文核心要点
- **核心摘要与技术贡献**：Combines error-detecting linear codes with threshold implementations (StaTI) to jointly protect lightweight block ciphers against combined side-channel and differential fault injection attacks.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch29.py::repro_dhooghe2024stati_tches`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper dhooghe2024stati-tches`）。
- **实测核心指标**：
  - `paper_slug`: `dhooghe2024stati-tches`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `TCHES 2024 StaTI fault-protected TI: 100/100 single-bit S-box output faults detected by linear parity invariant`
  - `metrics`: `{'trials': 100, 'single_bit_faults_detected': 100, 'detection_rate': 1.0}`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper dhooghe2024stati-tches
symagent repro-paper dhooghe2024stati-tches --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch29.py`、`src/symagent/analysis/paper_repro_suite.py`

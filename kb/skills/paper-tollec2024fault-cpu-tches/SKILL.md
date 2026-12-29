---
name: paper-tollec2024fault-cpu-tches
description: "Paper reproduction playbook for Simon Tollec, Vedad Hadžić, Pascal Nasahl, Mihail Asavoae, Roderick Bloem, Damien Couroussé, Karine Heydemann, Mathieu Jan, Stefan Mangard (2024, tollec2024fault-cpu-tches) - Fault-Resistant Partitioning of Secure CPUs"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, ASCON, fault, tollec2024fault-cpu-tches]
---

# 论文复现指南：Fault-Resistant Partitioning of Secure CPUs（2024）

## 1. 论文信息与边界声明
- **论文**：Simon Tollec, Vedad Hadžić, Pascal Nasahl, Mihail Asavoae, Roderick Bloem, Damien Couroussé, Karine Heydemann, Mathieu Jan, Stefan Mangard, *"Fault-Resistant Partitioning of Secure CPUs"*（TCHES 2024(4)，2024；库内 slug `tollec2024fault-cpu-tches`）。
- **原始链接**：https://doi.org/10.46586/tches.v2024.i4.179-204
- **关联算法**：`aes`, `ascon`｜分类：`fault`。
- **严格边界**：TCHES 2024 Fault-Resistant CPU Partitioning 16/16 redundant fault detection

## 2. 论文核心要点
- **核心摘要与技术贡献**：Formalizes hardware fault-resistant partitioning for RISC-V secure CPUs executing symmetric crypto routines, proving single- and multi-fault isolation via formal verification.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch29.py::repro_tollec2024fault_cpu_tches`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper tollec2024fault-cpu-tches`）。
- **实测核心指标**：
  - `paper_slug`: `tollec2024fault-cpu-tches`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `TCHES 2024 Tollec et al. Fault-Resistant CPU Partitioning: 16/16 single-byte AES input faults caught by redundant execution`
  - `metrics`: `{'fault_positions_tested': 16, 'detected': 16}`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper tollec2024fault-cpu-tches
symagent repro-paper tollec2024fault-cpu-tches --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch29.py`、`src/symagent/analysis/paper_repro_suite.py`

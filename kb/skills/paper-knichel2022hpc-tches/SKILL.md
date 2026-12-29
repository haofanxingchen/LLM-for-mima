---
name: paper-knichel2022hpc-tches
description: "Paper reproduction playbook for David Knichel, Pascal Sasdrich, Amir Moradi (2022, knichel2022hpc-tches) - Generic Hardware Private Circuits: Towards Automated Generation of Composable Secure Gadgets"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, PRESENT, ASCON, side-channel-masking, knichel2022hpc-tches]
---

# 论文复现指南：Generic Hardware Private Circuits: Towards Automated Generation of Composable Secure Gadgets（2022）

## 1. 论文信息与边界声明
- **论文**：David Knichel, Pascal Sasdrich, Amir Moradi, *"Generic Hardware Private Circuits: Towards Automated Generation of Composable Secure Gadgets"*（IACR TCHES 2022(1)，2022；库内 slug `knichel2022hpc-tches`）。
- **原始链接**：https://doi.org/10.46586/tches.v2022.i1.323-344
- **关联算法**：`aes`, `present`, `ascon`｜分类：`side-channel-masking`。
- **严格边界**：联动 Engine #47 验证 1 阶 DOM/HPC 与 2 阶 ISW 三份额布尔掩码探针均匀性。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Generalizes Hardware Private Circuits (HPC1/HPC2) to automatically synthesize arbitrary-order PINI-composable masked hardware gadgets resistant to physical glitches.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch32.py::_repro_knichel2022hpc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper knichel2022hpc-tches`）。
- **实测核心指标**：
  - `verified`: `True`
  - `hpc_dom1_and_isw2_verified`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper knichel2022hpc-tches
symagent repro-paper knichel2022hpc-tches --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch32.py`、`src/symagent/analysis/paper_repro_suite.py`

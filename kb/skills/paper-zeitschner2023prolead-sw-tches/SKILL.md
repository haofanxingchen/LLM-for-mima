---
name: paper-zeitschner2023prolead-sw-tches
description: "Paper reproduction playbook for Jannik Zeitschner, Nicolai Müller, Amir Moradi (2023, zeitschner2023prolead-sw-tches) - PROLEAD_SW: Probing-Based Software Leakage Detection for ARM Binaries"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, ASCON, PRESENT, side-channel-verification, zeitschner2023prolead-sw-tches]
---

# 论文复现指南：PROLEAD_SW: Probing-Based Software Leakage Detection for ARM Binaries（2023）

## 1. 论文信息与边界声明
- **论文**：Jannik Zeitschner, Nicolai Müller, Amir Moradi, *"PROLEAD_SW: Probing-Based Software Leakage Detection for ARM Binaries"*（IACR TCHES 2023(3)，2023；库内 slug `zeitschner2023prolead-sw-tches`）。
- **原始链接**：https://doi.org/10.46586/tches.v2023.i3.391-421
- **关联算法**：`aes`, `ascon`, `present`｜分类：`side-channel-verification`。
- **严格边界**：实证 ARM 寄存器份额覆写转换距离 HD(s0,s1)=HW(s) 的确定性一阶泄露。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Extends simulation-based probing leakage verification to compiled ARM Cortex-M binaries, automatically pinpointing microarchitectural register-overwrite leaks in masked AES and Ascon.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch31.py::_repro_zeitschner2023prolead_sw`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper zeitschner2023prolead-sw-tches`）。
- **实测核心指标**：
  - `verified`: `True`
  - `register_overwrite_equals_secret_hw`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper zeitschner2023prolead-sw-tches
symagent repro-paper zeitschner2023prolead-sw-tches --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch31.py`、`src/symagent/analysis/paper_repro_suite.py`

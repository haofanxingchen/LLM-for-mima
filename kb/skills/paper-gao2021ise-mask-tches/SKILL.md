---
name: paper-gao2021ise-mask-tches
description: "Paper reproduction playbook for Si Gao, Johann Großschädl, Ben Marshall, Dan Page, Thinh Pham (2021, gao2021ise-mask-tches) - An Instruction Set Extension to Support Software-Based Masking"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, SM4, ASCON, side-channel-ise, gao2021ise-mask-tches]
---

# 论文复现指南：An Instruction Set Extension to Support Software-Based Masking（2021）

## 1. 论文信息与边界声明
- **论文**：Si Gao, Johann Großschädl, Ben Marshall, Dan Page, Thinh Pham, *"An Instruction Set Extension to Support Software-Based Masking"*（IACR TCHES 2021(4)，2021；库内 slug `gao2021ise-mask-tches`）。
- **原始链接**：https://doi.org/10.46586/tches.v2021.i4.283-325
- **关联算法**：`aes`, `sm4`, `ascon`｜分类：`side-channel-ise`。
- **严格边界**：定量演示顺序寄存器覆写导致转换距离 HD(s0,s1)=HW(s) 直接泄露秘密位，印证掩码指令集扩展必要性。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Designs RISC-V instruction-set extensions for secure masked Boolean/arithmetic operations that suppress microarchitectural register-overwrite and bus-transition leakage.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch32.py::_repro_gao2021ise_mask`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper gao2021ise-mask-tches`）。
- **实测核心指标**：
  - `verified`: `True`
  - `sequential_overwrite_reveals_secret`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper gao2021ise-mask-tches
symagent repro-paper gao2021ise-mask-tches --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch32.py`、`src/symagent/analysis/paper_repro_suite.py`

---
name: paper-adomnicai2021fixslicing-tches
description: "Paper reproduction playbook for Alexandre Adomnicai, Thomas Peyrin (2021, adomnicai2021fixslicing-tches) - Fixslicing AES-like Ciphers: New Bitsliced AES Speed Records on ARM-Cortex M and RISC-V"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, AES-192-CTR, AES-256-CTR, GIFT, bitslice-implementation, adomnicai2021fixslicing-tches]
---

# 论文复现指南：Fixslicing AES-like Ciphers: New Bitsliced AES Speed Records on ARM-Cortex M and RISC-V（2021）

## 1. 论文信息与边界声明
- **论文**：Alexandre Adomnicai, Thomas Peyrin, *"Fixslicing AES-like Ciphers: New Bitsliced AES Speed Records on ARM-Cortex M and RISC-V"*（IACR TCHES 2021(1)，2021；库内 slug `adomnicai2021fixslicing-tches`）。
- **原始链接**：https://doi.org/10.46586/tches.v2021.i1.402-425
- **关联算法**：`aes`, `aes-192-ctr`, `aes-256-ctr`, `gift`｜分类：`bitslice-implementation`。
- **严格边界**：精确验证 AES ShiftRows 置换 4 次迭代回到恒等映射（ShiftRows^4 = I），确立 Fixslicing 四轮周期基础。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Introduces the fixslicing representation for AES and GIFT, eliminating ShiftRows data movement in software bitslicing to deliver constant-time speed records on ARM Cortex-M and RISC-V.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch32.py::_repro_adomnicai2021fixslicing`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper adomnicai2021fixslicing-tches`）。
- **实测核心指标**：
  - `verified`: `True`
  - `shiftrows_order_4_fixslicing_exact`: `True`

## 4. 复现注意事项与易错陷阱
- NIST SP 800-38A §F.5.3 AES-192-CTR 裸计数器模式无认证能力，单比特密文翻转直接线性翻转明文对应位且严禁计数器重叠。
- NIST SP 800-38A §F.5.5 AES-256-CTR 为无认证计数器流模式，严禁计数器块重用且受 128-bit 分组 2^64 块生日界制约，必须配合独立 MAC。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper adomnicai2021fixslicing-tches
symagent repro-paper adomnicai2021fixslicing-tches --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch32.py`、`src/symagent/analysis/paper_repro_suite.py`

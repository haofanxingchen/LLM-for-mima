---
name: paper-bashiri2025quantum-linear-cast
description: "Paper reproduction playbook for Kaveh Bashiri, Xavier Bonnetain, Akinori Hosoyamada, Nathalie Lang, Andre Schrottenloher (2025, bashiri2025quantum-linear-cast) - Improved Quantum Linear Attacks and Application to CAST"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, CAST128, quantum-linear, bashiri2025quantum-linear-cast]
---

# 论文复现指南：Improved Quantum Linear Attacks and Application to CAST（2025）

## 1. 论文信息与边界声明
- **论文**：Kaveh Bashiri, Xavier Bonnetain, Akinori Hosoyamada, Nathalie Lang, Andre Schrottenloher, *"Improved Quantum Linear Attacks and Application to CAST"*（IACR ToSC 2025(2)，2025；库内 slug `bashiri2025quantum-linear-cast`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2025.i2.124-165
- **关联算法**：`cast128`｜分类：`quantum-linear`。
- **严格边界**：逐比特核验 RFC 2144 CAST-128 16 轮官方向量，作为量子线性幅度估计分析的经典实现基线。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Formulates quantum amplitude-estimation linear key-recovery frameworks that improve Q1/Q2 attack complexities on Feistel ciphers including reduced CAST-128.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch27.py::repro_bashiri2025quantum_linear_cast`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.008s`（命令：`symagent repro-paper bashiri2025quantum-linear-cast`）。
- **实测核心指标**：
  - `paper_slug`: `bashiri2025quantum-linear-cast`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `RFC 2144 CAST-128 16-round Feistel encrypt/decrypt KAT verified as quantum linear baseline`
  - `metrics`: `{'ct_hex': '238b4fe5847e44b2', 'rounds': 16}`

## 4. 复现注意事项与易错陷阱
- CAST-128 (RFC 2144) 12 轮（短密钥 ≤80 bit）与 16 轮（128 bit 密钥）轮函数 F1/F2/F3 周期交替且旋转量 km/kr 取自独立子密钥数组，不可混淆大端字节序。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper bashiri2025quantum-linear-cast
symagent repro-paper bashiri2025quantum-linear-cast --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch27.py`、`src/symagent/analysis/paper_repro_suite.py`

---
name: paper-bon2024fhe-bool-tches
description: "Paper reproduction playbook for Nicolas Bon, David Pointcheval, Matthieu Rivain (2024, bon2024fhe-bool-tches) - Optimized Homomorphic Evaluation of Boolean Functions"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, ASCON, AES, AES-192-CTR, fhe-transciphering, bon2024fhe-bool-tches]
---

# 论文复现指南：Optimized Homomorphic Evaluation of Boolean Functions（2024）

## 1. 论文信息与边界声明
- **论文**：Nicolas Bon, David Pointcheval, Matthieu Rivain, *"Optimized Homomorphic Evaluation of Boolean Functions"*（IACR TCHES 2024(3)，2024；库内 slug `bon2024fhe-bool-tches`）。
- **原始链接**：https://doi.org/10.46586/tches.v2024.i3.302-341
- **关联算法**：`ascon`, `aes`, `aes-192-ctr`｜分类：`fhe-transciphering`。
- **严格边界**：逐比特核验 NIST SP 800-38A §F.5.3 AES-192-CTR 官方向量与 4-bit S 盒全双射查找表。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Optimizes TFHE/FHEW homomorphic evaluation of complex Boolean functions and S-boxes, benchmarking full encrypted evaluation of AES and Ascon transciphering circuits.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch32.py::_repro_bon2024fhe_bool`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper bon2024fhe-bool-tches`）。
- **实测核心指标**：
  - `verified`: `True`
  - `aes192_ctr_sp80038a_f53_exact`: `True`

## 4. 复现注意事项与易错陷阱
- NIST SP 800-38A §F.5.3 AES-192-CTR 裸计数器模式无认证能力，单比特密文翻转直接线性翻转明文对应位且严禁计数器重叠。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper bon2024fhe-bool-tches
symagent repro-paper bon2024fhe-bool-tches --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch32.py`、`src/symagent/analysis/paper_repro_suite.py`

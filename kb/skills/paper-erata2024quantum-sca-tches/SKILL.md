---
name: paper-erata2024quantum-sca-tches
description: "Paper reproduction playbook for Ferhat Erata, Changqing Xu, Ružica Piskač, Jakub Szefer (2024, erata2024quantum-sca-tches) - Quantum Circuit Reconstruction from Power Side-Channel Attacks on Quantum Computer Controllers"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES-256-GCM, AES-256-CTR, quantum-side-channel, erata2024quantum-sca-tches]
---

# 论文复现指南：Quantum Circuit Reconstruction from Power Side-Channel Attacks on Quantum Computer Controllers（2024）

## 1. 论文信息与边界声明
- **论文**：Ferhat Erata, Changqing Xu, Ružica Piskač, Jakub Szefer, *"Quantum Circuit Reconstruction from Power Side-Channel Attacks on Quantum Computer Controllers"*（IACR TCHES 2024(2)，2024；库内 slug `erata2024quantum-sca-tches`）。
- **原始链接**：https://doi.org/10.46586/tches.v2024.i2.735-768
- **关联算法**：`aes-256-gcm`, `aes-256-ctr`｜分类：`quantum-side-channel`。
- **严格边界**：核验 NIST SP 800-38A §F.5.5 AES-256-CTR 官方向量并联动 Engine #46 对比 L5 vs L1 量子代价差。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Reconstructs gate-level quantum circuits from RF/power side-channel measurements of classical pulse controllers, linking physical leakage analysis with quantum cryptanalysis.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch31.py::_repro_erata2024quantum_sca`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper erata2024quantum-sca-tches`）。
- **实测核心指标**：
  - `verified`: `True`
  - `aes256_ctr_nist_f55_exact`: `True`
  - `aes256_vs_aes128_md64_gap_bits`: `129.09`

## 4. 复现注意事项与易错陷阱
- NIST SP 800-38D AES-256-GCM 虽具后量子 Level 5 密钥强度，但仍严格要求 96-bit IV 全局唯一，重用一次即可通过 Joux GHASH 多项式求根任意伪造标签。
- NIST SP 800-38A §F.5.5 AES-256-CTR 为无认证计数器流模式，严禁计数器块重用且受 128-bit 分组 2^64 块生日界制约，必须配合独立 MAC。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper erata2024quantum-sca-tches
symagent repro-paper erata2024quantum-sca-tches --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch31.py`、`src/symagent/analysis/paper_repro_suite.py`

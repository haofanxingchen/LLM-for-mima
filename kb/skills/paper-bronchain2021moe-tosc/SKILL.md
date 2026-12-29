---
name: paper-bronchain2021moe-tosc
description: "Paper reproduction playbook for Olivier Bronchain, Sebastian Faust, Virginie Lallemand, Gregor Leander, Léo Perrin, François-Xavier Standaert (2021, bronchain2021moe-tosc) - MOE: Multiplication Operated Encryption with Trojan Resilience"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, AES-256-GCM, leakage-resilient-aead, bronchain2021moe-tosc]
---

# 论文复现指南：MOE: Multiplication Operated Encryption with Trojan Resilience（2021）

## 1. 论文信息与边界声明
- **论文**：Olivier Bronchain, Sebastian Faust, Virginie Lallemand, Gregor Leander, Léo Perrin, François-Xavier Standaert, *"MOE: Multiplication Operated Encryption with Trojan Resilience"*（IACR ToSC 2021(1)，2021；库内 slug `bronchain2021moe-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2021.i1.78-129
- **关联算法**：`aes`, `aes-256-gcm`｜分类：`leakage-resilient-aead`。
- **严格边界**：逐比特命中 NIST SP 800-38D AES-256-GCM TC14 官方向量并对照木马/泄露弹性加密框架。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Designs a leakage- and trojan-resilient encryption scheme leveraging hardware multipliers and analyzes side-channel leakage amplification in split-circuit designs.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch31.py::_repro_bronchain2021moe`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.025s`（命令：`symagent repro-paper bronchain2021moe-tosc`）。
- **实测核心指标**：
  - `verified`: `True`
  - `aes256_gcm_tc14_exact`: `True`

## 4. 复现注意事项与易错陷阱
- NIST SP 800-38D AES-256-GCM 虽具后量子 Level 5 密钥强度，但仍严格要求 96-bit IV 全局唯一，重用一次即可通过 Joux GHASH 多项式求根任意伪造标签。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper bronchain2021moe-tosc
symagent repro-paper bronchain2021moe-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch31.py`、`src/symagent/analysis/paper_repro_suite.py`

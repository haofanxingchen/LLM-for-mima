---
name: paper-bouillaguet2020pcg-tosc
description: "Paper reproduction playbook for Charles Bouillaguet, Florette Martinez, Julia Sauvage (2020, bouillaguet2020pcg-tosc) - Practical Seed-Recovery for the PCG Pseudo-Random Number Generator"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, CHACHA20, SALSA20, prng-state-recovery, bouillaguet2020pcg-tosc]
---

# 论文复现指南：Practical Seed-Recovery for the PCG Pseudo-Random Number Generator（2020）

## 1. 论文信息与边界声明
- **论文**：Charles Bouillaguet, Florette Martinez, Julia Sauvage, *"Practical Seed-Recovery for the PCG Pseudo-Random Number Generator"*（IACR ToSC 2020(3)，2020；库内 slug `bouillaguet2020pcg-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2020.i3.175-196
- **关联算法**：`chacha20`, `salsa20`｜分类：`prng-state-recovery`。
- **严格边界**：仅凭 3 个连续 16-bit 输出与 65,536 次定向枚举实时精确还原 32-bit 状态 PCG 种子。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Demonstrates practical full-state recovery on non-cryptographic LCG-based PCG generators from short output windows, motivating cryptographic CSPRNGs such as ChaCha20.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch30.py::_repro_bouillaguet2020pcg`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.05s`（命令：`symagent repro-paper bouillaguet2020pcg-tosc`）。
- **实测核心指标**：
  - `verified`: `True`
  - `pcg_outputs_observed`: `3`
  - `search_candidates_tested`: `65536`
  - `recovered_exact_seed_hex`: `0x13579bdf`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper bouillaguet2020pcg-tosc
symagent repro-paper bouillaguet2020pcg-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch30.py`、`src/symagent/analysis/paper_repro_suite.py`

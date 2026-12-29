---
name: paper-faust2025packed-tches
description: "Paper reproduction playbook for Sebastian Faust, Maximilian Orlt, Kathrin Wirschem, Liang Zhao (2025, faust2025packed-tches) - All-You-Can-Compute: Packed Secret Sharing for Combined Resilience"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, ASCON, side-channel, faust2025packed-tches]
---

# 论文复现指南：All-You-Can-Compute: Packed Secret Sharing for Combined Resilience（2025）

## 1. 论文信息与边界声明
- **论文**：Sebastian Faust, Maximilian Orlt, Kathrin Wirschem, Liang Zhao, *"All-You-Can-Compute: Packed Secret Sharing for Combined Resilience"*（IACR TCHES 2025(2)，2025；库内 slug `faust2025packed-tches`）。
- **原始链接**：https://doi.org/10.46586/tches.v2025.i2.420-459
- **关联算法**：`aes`, `ascon`｜分类：`side-channel`。
- **严格边界**：TCHES 2025 Packed Shamir secret sharing over GF(257) + live fault detection

## 2. 论文核心要点
- **核心摘要与技术贡献**：Develops packed polynomial secret sharing gadgets achieving simultaneous high-order probing side-channel security and active fault-injection detection for symmetric cipher implementations.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch28.py::repro_faust2025packed_tches`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper faust2025packed-tches`）。
- **实测核心指标**：
  - `paper_slug`: `faust2025packed-tches`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Packed polynomial secret sharing over GF(257) verified: recovers both secrets & detects active fault injection`
  - `metrics`: `{'field_p': 257, 'secrets_packed': 2, 'fault_detected': True}`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper faust2025packed-tches
symagent repro-paper faust2025packed-tches --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch28.py`、`src/symagent/analysis/paper_repro_suite.py`

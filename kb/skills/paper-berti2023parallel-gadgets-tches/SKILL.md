---
name: paper-berti2023parallel-gadgets-tches
description: "Paper reproduction playbook for Francesco Berti, Sebastian Faust, Maximilian Orlt (2023, berti2023parallel-gadgets-tches) - Provable Secure Parallel Gadgets"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, ASCON, SKINNY, side-channel-masking, berti2023parallel-gadgets-tches]
---

# 论文复现指南：Provable Secure Parallel Gadgets（2023）

## 1. 论文信息与边界声明
- **论文**：Francesco Berti, Sebastian Faust, Maximilian Orlt, *"Provable Secure Parallel Gadgets"*（IACR TCHES 2023(4)，2023；库内 slug `berti2023parallel-gadgets-tches`）。
- **原始链接**：https://doi.org/10.46586/tches.v2023.i4.420-459
- **关联算法**：`aes`, `ascon`, `skinny`｜分类：`side-channel-masking`。
- **严格边界**：证明跨并行 DOM AND 门复随机位 r 会触发异或抵消暴露 a0&(b^c)，印证并行独立随机数需求。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Proves composable parallel probing security for masked multiplication gadgets operating across concurrent S-box slices, bounding fresh randomness reuse across parallel lanes.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch31.py::_repro_berti2023parallel_gadgets`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper berti2023parallel-gadgets-tches`）。
- **实测核心指标**：
  - `verified`: `True`
  - `shared_randomness_cancellation_proven`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper berti2023parallel-gadgets-tches
symagent repro-paper berti2023parallel-gadgets-tches --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch31.py`、`src/symagent/analysis/paper_repro_suite.py`

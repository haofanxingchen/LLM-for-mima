---
name: paper-cassiers2024ascon-gadgets-tches
description: "Paper reproduction playbook for Gaëtan Cassiers, François-Xavier Standaert, Corentin Verhamme (2024, cassiers2024ascon-gadgets-tches) - Low-Latency Masked Gadgets Robust against Physical Defaults with Application to Ascon"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, ASCON, ASCON-AEAD128, ASCON-HASH256, side-channel-masking, cassiers2024ascon-gadgets-tches]
---

# 论文复现指南：Low-Latency Masked Gadgets Robust against Physical Defaults with Application to Ascon（2024）

## 1. 论文信息与边界声明
- **论文**：Gaëtan Cassiers, François-Xavier Standaert, Corentin Verhamme, *"Low-Latency Masked Gadgets Robust against Physical Defaults with Application to Ascon"*（IACR TCHES 2024(3)，2024；库内 slug `cassiers2024ascon-gadgets-tches`）。
- **原始链接**：https://doi.org/10.46586/tches.v2024.i3.603-633
- **关联算法**：`ascon`, `ascon-aead128`, `ascon-hash256`｜分类：`side-channel-masking`。
- **严格边界**：联动 Engine #47 核验 Ascon 5-bit Chi AND 深度=1、5 个 AND 门及 1/2 阶探针安全性。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Designs composable low-latency PINI hardware masking gadgets resilient to glitches and transitions, achieving high-throughput masked NIST SP 800-232 Ascon implementations.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch31.py::_repro_cassiers2024ascon_gadgets`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper cassiers2024ascon-gadgets-tches`）。
- **实测核心指标**：
  - `verified`: `True`
  - `ascon_and_depth`: `1`
  - `ascon_dom1_random_bits`: `5`

## 4. 复现注意事项与易错陷阱
- NIST SP 800-232 (2025) 正式版 Ascon-AEAD128 改用小端序、128-bit 速率、IV=0x00001000808C0001、0x01 填充及最高位域分隔位 st[4]^=2^63，严禁与早期大端 CAESAR/LWC v1.2 草案混用。
- NIST SP 800-232 §5.1 正式版 Ascon-Hash256 采用小端序字节排列、0x01 填充字节与 IV 0x0000080100CC0002（不可与早期大端 Ascon-Hash v1.2 混用）。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper cassiers2024ascon-gadgets-tches
symagent repro-paper cassiers2024ascon-gadgets-tches --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch31.py`、`src/symagent/analysis/paper_repro_suite.py`

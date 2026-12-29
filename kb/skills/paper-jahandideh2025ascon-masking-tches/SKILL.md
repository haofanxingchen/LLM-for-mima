---
name: paper-jahandideh2025ascon-masking-tches
description: "Paper reproduction playbook for Vahid Jahandideh, Bart Mennink, Lejla Batina (2025, jahandideh2025ascon-masking-tches) - Probing Secure Composability Without Fresh Randomness"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, ASCON, ASCON-AEAD128, ASCON-HASH256, side-channel, jahandideh2025ascon-masking-tches]
---

# 论文复现指南：Probing Secure Composability Without Fresh Randomness（2025）

## 1. 论文信息与边界声明
- **论文**：Vahid Jahandideh, Bart Mennink, Lejla Batina, *"Probing Secure Composability Without Fresh Randomness"*（IACR TCHES 2025(4)，2025；库内 slug `jahandideh2025ascon-masking-tches`）。
- **原始链接**：https://doi.org/10.46586/tches.v2025.i4.972-1009
- **关联算法**：`ascon`, `ascon-aead128`, `ascon-hash256`｜分类：`side-channel`。
- **严格边界**：TCHES 2025 2-share masked Ascon 5-bit chi gadget 32/32 exact verification

## 2. 论文核心要点
- **核心摘要与技术贡献**：Proves glitch-extended probing-secure deterministic masking composability without fresh per-round randomness and demonstrates efficient masked implementations of the Ascon chi nonlinear layer.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch28.py::repro_jahandideh2025ascon_masking_tches`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper jahandideh2025ascon-masking-tches`）。
- **实测核心指标**：
  - `paper_slug`: `jahandideh2025ascon-masking-tches`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `2-share Boolean-masked Ascon 5-bit chi gadget verified exact across all 32/32 inputs (probing security core)`
  - `metrics`: `{'inputs_verified': 32, 'shares': 2, 'all_exact': True}`

## 4. 复现注意事项与易错陷阱
- NIST SP 800-232 (2025) 正式版 Ascon-AEAD128 改用小端序、128-bit 速率、IV=0x00001000808C0001、0x01 填充及最高位域分隔位 st[4]^=2^63，严禁与早期大端 CAESAR/LWC v1.2 草案混用。
- NIST SP 800-232 §5.1 正式版 Ascon-Hash256 采用小端序字节排列、0x01 填充字节与 IV 0x0000080100CC0002（不可与早期大端 Ascon-Hash v1.2 混用）。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper jahandideh2025ascon-masking-tches
symagent repro-paper jahandideh2025ascon-masking-tches --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch28.py`、`src/symagent/analysis/paper_repro_suite.py`

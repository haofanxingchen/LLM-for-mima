---
name: paper-mennink2023duplex-tosc
description: "Paper reproduction playbook for Bart Mennink (2023, mennink2023duplex-tosc) - Understanding the Duplex and Its Security"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, ASCON, XOODYAK, KECCAK, SHA3, sponge-duplex-proof, mennink2023duplex-tosc]
---

# 论文复现指南：Understanding the Duplex and Its Security（2023）

## 1. 论文信息与边界声明
- **论文**：Bart Mennink, *"Understanding the Duplex and Its Security"*（IACR ToSC 2023(2)，2023；库内 slug `mennink2023duplex-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2023.i2.1-46
- **关联算法**：`ascon`, `xoodyak`, `keccak`, `sha3`｜分类：`sponge-duplex-proof`。
- **严格边界**：实证 NIST SP 800-232 Ascon-AEAD128 全态双工海绵中 AAD 改动同步耦合密文与标签。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Systematically unifies full-state keyed duplex security proofs across multi-user, nonce-misuse, and rekeying regimes underlying Ascon, Xoodyak, and Keccak-based AEADs.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch31.py::_repro_mennink2023duplex`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper mennink2023duplex-tosc`）。
- **实测核心指标**：
  - `verified`: `True`
  - `duplex_aad_couples_ct_and_tag`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper mennink2023duplex-tosc
symagent repro-paper mennink2023duplex-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch31.py`、`src/symagent/analysis/paper_repro_suite.py`

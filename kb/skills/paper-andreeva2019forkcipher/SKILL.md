---
name: paper-andreeva2019forkcipher
description: "Paper reproduction playbook for Elena Andreeva, Virginie Lallemand, Antoon Purnal, Reza Reyhanitabar, Arnab Roy, Damian Vizár (2019, andreeva2019forkcipher) - Forkcipher: A New Primitive for Authenticated Encryption of Very Short Messages"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, FORKSKINNY, SKINNY, 1.1-K, andreeva2019forkcipher]
---

# 论文复现指南：Forkcipher: A New Primitive for Authenticated Encryption of Very Short Messages（2019）

## 1. 论文信息与边界声明
- **论文**：Elena Andreeva, Virginie Lallemand, Antoon Purnal, Reza Reyhanitabar, Arnab Roy, Damian Vizár, *"Forkcipher: A New Primitive for Authenticated Encryption of Very Short Messages"*（ASIACRYPT 2019, LNCS 11922, pp. 153-182，2019；库内 slug `andreeva2019forkcipher`）。
- **原始链接**：https://doi.org/10.1007/978-3-030-34621-8_6
- **关联算法**：`forkskinny`, `skinny`｜分类：`1.1-K`。
- **严格边界**：Verifies ForkSkinny-64-192 dual-branch expansion (C0, C1) and exact inverse plaintext + sibling C1 reconstruction.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Introduces the Forkcipher symmetric primitive and instantiates ForkSkinny (ForkAE NIST LWC Round 2), achieving single-pass expanding authenticated encryption for short IoT packets.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch19.py::repro_andreeva2019forkcipher`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper andreeva2019forkcipher`）。
- **实测核心指标**：
  - `c0_hex`: `3b7b8df72b1a862a`
  - `c1_hex`: `5fd1aeadbdadff3f`
  - `plaintext_recovered_from_c0`: `True`
  - `sibling_c1_reconstructed_exact`: `True`
  - `branches_distinct`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper andreeva2019forkcipher
symagent repro-paper andreeva2019forkcipher --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch19.py`、`src/symagent/analysis/paper_repro_suite.py`

---
name: paper-daemen2020subterranean
description: "Paper reproduction playbook for Joan Daemen, Pedro Maat Costa Massolino, Alireza Mehrdad, Yann Rotella (2020, daemen2020subterranean) - The Subterranean 2.0 Cipher Suite"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SUBTERRANEAN, 1.1-K, daemen2020subterranean]
---

# 论文复现指南：The Subterranean 2.0 Cipher Suite（2020）

## 1. 论文信息与边界声明
- **论文**：Joan Daemen, Pedro Maat Costa Massolino, Alireza Mehrdad, Yann Rotella, *"The Subterranean 2.0 Cipher Suite"*（IACR ToSC 2020(S1), pp. 262-294，2020；库内 slug `daemen2020subterranean`）。
- **原始链接**：https://doi.org/10.13154/tosc.v2020.iS1.262-294
- **关联算法**：`subterranean`｜分类：`1.1-K`。
- **严格边界**：Verifies Subterranean 2.0 257-bit pi bijection and 256-bit duplex XOF determinism and avalanche.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Presents Subterranean 2.0 (NIST LWC Round 2), a 257-bit single-cycle permutation composed of chi-iota-theta-pi with duplex XOF, 256-bit hashing, and authenticated encryption.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch19.py::repro_daemen2020subterranean`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.004s`（命令：`symagent repro-paper daemen2020subterranean`）。
- **实测核心指标**：
  - `pi_mod257_bijective`: `True`
  - `empty_digest_hex`: `774bd2ac6c0db4334de2b673c183d1031bbba5fb63cc15270daafbbe1f77fa7f`
  - `abc_digest_hex`: `63bd5e423ba6197b9a0d68cc74c05dc944f74db4b0955f217793f27e28000af3`
  - `digest_hamming_distance_bits`: `138`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper daemen2020subterranean
symagent repro-paper daemen2020subterranean --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch19.py`、`src/symagent/analysis/paper_repro_suite.py`

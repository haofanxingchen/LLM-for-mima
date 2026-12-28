---
name: paper-canteaut2020saturnin
description: "Paper reproduction playbook for Anne Canteaut, Sébastien Duval, Gaëtan Leurent, María Naya-Plasencia, Léo Perrin, Thomas Pornin, André Schrottenloher (2020, canteaut2020saturnin) - Saturnin: A Suite of Lightweight Symmetric Algorithms for Post-Quantum Security"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SATURNIN, 1.1-K, canteaut2020saturnin]
---

# 论文复现指南：Saturnin: A Suite of Lightweight Symmetric Algorithms for Post-Quantum Security（2020）

## 1. 论文信息与边界声明
- **论文**：Anne Canteaut, Sébastien Duval, Gaëtan Leurent, María Naya-Plasencia, Léo Perrin, Thomas Pornin, André Schrottenloher, *"Saturnin: A Suite of Lightweight Symmetric Algorithms for Post-Quantum Security"*（IACR ToSC 2020(S1), pp. 160-207，2020；库内 slug `canteaut2020saturnin`）。
- **原始链接**：https://doi.org/10.13154/tosc.v2020.iS1.160-207
- **关联算法**：`saturnin`｜分类：`1.1-K`。
- **严格边界**：Verifies Saturnin-256 sigma_0/sigma_1 S-boxes (DU=4), GF(2^4) MDS BN=5, and full 256-bit encryption/decryption roundtrip.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Designs Saturnin-256, a 256-bit block, 256-bit key lightweight SPN arranged on a 4x4x4 nibble cube with 10 super-rounds (20 rounds), targeting 128-bit quantum security against Grover and quantum collision search.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch19.py::repro_canteaut2020saturnin`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.016s`（命令：`symagent repro-paper canteaut2020saturnin`）。
- **实测核心指标**：
  - `sigma0_du_nl`: `(4, 4.0)`
  - `sigma1_du_nl`: `(4, 4.0)`
  - `mds_verified`: `True`
  - `roundtrip_256bit_ok`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper canteaut2020saturnin
symagent repro-paper canteaut2020saturnin --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch19.py`、`src/symagent/analysis/paper_repro_suite.py`

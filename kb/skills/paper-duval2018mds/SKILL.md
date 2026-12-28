---
name: paper-duval2018mds
description: "Paper reproduction playbook for Sébastien Duval, Gaëtan Leurent (2018, duval2018mds) - MDS Matrices with Lightweight Circuits"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SATURNIN, LED, JOLTIK, 2.4-K, duval2018mds]
---

# 论文复现指南：MDS Matrices with Lightweight Circuits（2018）

## 1. 论文信息与边界声明
- **论文**：Sébastien Duval, Gaëtan Leurent, *"MDS Matrices with Lightweight Circuits"*（IACR ToSC 2018(2), pp. 48-78，2018；库内 slug `duval2018mds`）。
- **原始链接**：https://doi.org/10.13154/tosc.v2018.i2.48-78
- **关联算法**：`saturnin`, `led`, `joltik`｜分类：`2.4-K`。
- **严格边界**：Verifies exact GF(2^4) MDS property (all 69 submatrices invertible, BN=5) for LED, Joltik, and Saturnin plus 4-round Wide-Trail bound=25.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Systematically searches for 4x4 MDS matrices over GF(2^4) and GF(2^8) with minimal XOR gate counts and low circuit depth, directly powering modern Wide-Trail lightweight ciphers such as Saturnin.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch19.py::repro_duval2018mds`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.035s`（命令：`symagent repro-paper duval2018mds`）。
- **实测核心指标**：
  - `led_mds_bn`: `5`
  - `joltik_hadamard_mds`: `True`
  - `saturnin_mds`: `True`
  - `led_4r_wide_trail_min_active`: `25`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper duval2018mds
symagent repro-paper duval2018mds --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch19.py`、`src/symagent/analysis/paper_repro_suite.py`

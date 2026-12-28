---
name: paper-mendel2009echo-rebound
description: "Paper reproduction playbook for Florian Mendel, Thomas Peyrin, Christian Rechberger, Martin Schläffer (2009, mendel2009echo-rebound) - Improved Cryptanalysis of the Reduced Grøstl Compression Function, ECHO Permutation and AES Block Cipher"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, GROESTL, rebound-aes-like, mendel2009echo-rebound]
---

# 论文复现指南：Improved Cryptanalysis of the Reduced Grøstl Compression Function, ECHO Permutation and AES Block Cipher（2009）

## 1. 论文信息与边界声明
- **论文**：Florian Mendel, Thomas Peyrin, Christian Rechberger, Martin Schläffer, *"Improved Cryptanalysis of the Reduced Grøstl Compression Function, ECHO Permutation and AES Block Cipher"*（SAC 2009 (LNCS 5867, pp. 16-35)，2009；库内 slug `mendel2009echo-rebound`）。
- **原始链接**：https://doi.org/10.1007/978-3-642-05445-7_2
- **关联算法**：`aes`, `groestl`｜分类：`rebound/aes-like`。
- **严格边界**：AES-like 5-round start-from-the-middle rebound DoF analysis and concrete inbound pair verification.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Refines start-from-the-middle rebound inbound merging to extend distinguishers and collision attacks on Grøstl, ECHO, and AES-based compression functions.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch18.py::repro_mendel2009echo_rebound`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper mendel2009echo-rebound`）。
- **实测核心指标**：
  - `cipher`: `aes`
  - `total_rounds_analyzed`: `5`
  - `inbound_dof_bits`: `None`
  - `outbound_prob_log2`: `-24.0`
  - `concrete_inbound_pair_verified`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper mendel2009echo-rebound
symagent repro-paper mendel2009echo-rebound --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch18.py`、`src/symagent/analysis/paper_repro_suite.py`

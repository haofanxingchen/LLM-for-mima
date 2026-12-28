---
name: paper-kuwakado2010feistel-simon
description: "Paper reproduction playbook for Hidenori Kuwakado, Masakatu Morii (2010, kuwakado2010feistel-simon) - Quantum Distinguisher between the 3-Round Feistel Cipher and the Random Permutation"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, DES, CAMELLIA, CLEFIA, 2.3-G, kuwakado2010feistel-simon]
---

# 论文复现指南：Quantum Distinguisher between the 3-Round Feistel Cipher and the Random Permutation（2010）

## 1. 论文信息与边界声明
- **论文**：Hidenori Kuwakado, Masakatu Morii, *"Quantum Distinguisher between the 3-Round Feistel Cipher and the Random Permutation"*（IEEE ISIT 2010, pp. 2682-2685，2010；库内 slug `kuwakado2010feistel-simon`）。
- **原始链接**：https://doi.org/10.1109/ISIT.2010.5513654
- **关联算法**：`des`, `camellia`, `clefia`｜分类：`2.3-G`。
- **严格边界**：Verifies exact hidden period s = F1(a0) ^ F1(a1) across all 128 inputs of a 3-round 12-bit Luby-Rackoff Feistel network.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Applies Simon's quantum period-finding algorithm to distinguish 3-round Luby-Rackoff Feistel networks from random permutations in polynomial O(n) Q2 superposition queries, founding quantum symmetric cryptanalysis.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch19.py::repro_kuwakado2010feistel_simon`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper kuwakado2010feistel-simon`）。
- **实测核心指标**：
  - `hidden_period_s`: `0x1b`
  - `exact_periodicity_verified_all_128_inputs`: `True`
  - `q2_queries_log2_128bit`: `7.0`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper kuwakado2010feistel-simon
symagent repro-paper kuwakado2010feistel-simon --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch19.py`、`src/symagent/analysis/paper_repro_suite.py`

---
name: paper-liu2020rebound-gimli
description: "Paper reproduction playbook for Fukang Liu, Takanori Isobe, Willi Meier (2020, liu2020rebound-gimli) - Automatic Verification of Differential Characteristics: Application to Reduced Gimli"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, GIMLI, rebound-arx-hash, liu2020rebound-gimli]
---

# 论文复现指南：Automatic Verification of Differential Characteristics: Application to Reduced Gimli（2020）

## 1. 论文信息与边界声明
- **论文**：Fukang Liu, Takanori Isobe, Willi Meier, *"Automatic Verification of Differential Characteristics: Application to Reduced Gimli"*（CRYPTO 2020 (LNCS 12172, pp. 219-248)，2020；库内 slug `liu2020rebound-gimli`）。
- **原始链接**：https://doi.org/10.1007/978-3-030-56877-1_8
- **关联算法**：`gimli`｜分类：`rebound/arx-hash`。
- **严格边界**：Gimli-Hash collision-domain separation and 384-bit Gimli permutation 1-bit differential avalanche audit.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Develops SAT/SMT-aided differential trail verification and rebound-style message-modification collision attacks on reduced Gimli-Hash and Gimli permutations.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch18.py::repro_liu2020rebound_gimli`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper liu2020rebound-gimli`）。
- **实测核心指标**：
  - `gimli_hash_distinct`: `True`
  - `gimli_perm_1bit_avalanche`: `190`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper liu2020rebound-gimli
symagent repro-paper liu2020rebound-gimli --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch18.py`、`src/symagent/analysis/paper_repro_suite.py`

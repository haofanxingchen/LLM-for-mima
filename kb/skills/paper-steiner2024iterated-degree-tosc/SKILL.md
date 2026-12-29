---
name: paper-steiner2024iterated-degree-tosc
description: "Paper reproduction playbook for Matthias Johann Steiner (2024, steiner2024iterated-degree-tosc) - Solving Degree Bounds for Iterated Polynomial Systems"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, POSEIDON, POSEIDON2, MIMC, GMIMC, RESCUE-PRIME, algebraic-zk, steiner2024iterated-degree-tosc]
---

# 论文复现指南：Solving Degree Bounds for Iterated Polynomial Systems（2024）

## 1. 论文信息与边界声明
- **论文**：Matthias Johann Steiner, *"Solving Degree Bounds for Iterated Polynomial Systems"*（IACR ToSC 2024(1)，2024；库内 slug `steiner2024iterated-degree-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2024.i1.357-411
- **关联算法**：`poseidon`, `poseidon2`, `mimc`, `gmimc`, `rescue-prime`｜分类：`algebraic-zk`。
- **严格边界**：ToSC 2024 Poseidon2-Goldilocks & iterated Macaulay degree bound 7^8

## 2. 论文核心要点
- **核心摘要与技术贡献**：Proves sharp Macaulay and Castelnuovo-Mumford regularity solving-degree upper bounds for iterated low-degree polynomial systems arising in Gröbner-basis cryptanalysis of ZK hash functions.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch28.py::repro_steiner2024iterated_degree_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper steiner2024iterated-degree-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `steiner2024iterated-degree-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Poseidon2-Goldilocks permutation & Steiner (ToSC 2024) iterated Macaulay degree bound 7^8 verified`
  - `metrics`: `{'poseidon2_out0': 787207447405009489, 'iterated_degree_8r': 5764801}`

## 4. 复现注意事项与易错陷阱
- Poseidon 在大素域 F_p 上采用 HADES 策略（外层全 S 盒轮 + 中层部分单 S 盒轮），代数/Gröbner 基与 CICO 攻击复杂度高度依赖部分轮数 R_P 与 S 盒幂次 alpha。
- GMiMC-erf 在大素域 F_p 上采用扩展 Feistel 单 S 盒更新，其高阶差分与单变量代数度增长在分支数 t 较大时显着慢于全 SPN，需足额轮数防插值与零和攻击。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper steiner2024iterated-degree-tosc
symagent repro-paper steiner2024iterated-degree-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch28.py`、`src/symagent/analysis/paper_repro_suite.py`

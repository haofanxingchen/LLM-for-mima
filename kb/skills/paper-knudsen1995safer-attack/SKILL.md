---
name: paper-knudsen1995safer-attack
description: "Paper reproduction playbook for Lars R. Knudsen (1995, knudsen1995safer-attack) - A Key-Schedule Weakness in SAFER K-64"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SAFER, 1.1-A, knudsen1995safer-attack]
---

# 论文复现指南：A Key-Schedule Weakness in SAFER K-64（1995）

## 1. 论文信息与边界声明
- **论文**：Lars R. Knudsen, *"A Key-Schedule Weakness in SAFER K-64"*（CRYPTO 1995，1995；库内 slug `knudsen1995safer-attack`）。
- **原始链接**：https://doi.org/10.1007/3-540-44750-4_22
- **关联算法**：`safer`｜分类：`1.1-A`。
- **严格边界**：Audits SAFER EXP S-box XOR DU=128 and verifies the exact half-period complement identity EXP[x]+EXP[x^128]=257.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Demonstrates a key-schedule weakness in SAFER K-64 enabling related-key attacks and hash-mode collisions, motivating Massey's strengthened SAFER SK-64.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch20.py::repro_knudsen1995safer_attack`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.059s`（命令：`symagent repro-paper knudsen1995safer-attack`）。
- **实测核心指标**：
  - `safer_exp_xor_du`: `128`
  - `safer_exp_nl`: `82`
  - `half_period_complement_pairs`: `254`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- SAFER K-64 交替使用模 257 指数盒 45^x 与对数盒 log_45(x) 搭配 2-PHT 扩散；注意 45^(x^128) = -45^x (mod 257) 导致 EXP 盒 XOR 差分均匀度高达 128，但字节级模加/异或混合抵消了简单差分。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper knudsen1995safer-attack
symagent repro-paper knudsen1995safer-attack --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch20.py`、`src/symagent/analysis/paper_repro_suite.py`

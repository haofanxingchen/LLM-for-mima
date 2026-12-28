---
name: paper-albrecht2014pride
description: "Paper reproduction playbook for Martin R. Albrecht, Benedikt Driessen, Elif Bilge Kavun, Gregor Leander, Christof Paar, Tolga Yalçın (2014, albrecht2014pride) - Block Ciphers — Focus on the Linear Layer (feat. PRIDE)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, PRIDE, 1.1-K, albrecht2014pride]
---

# 论文复现指南：Block Ciphers — Focus on the Linear Layer (feat. PRIDE)（2014）

## 1. 论文信息与边界声明
- **论文**：Martin R. Albrecht, Benedikt Driessen, Elif Bilge Kavun, Gregor Leander, Christof Paar, Tolga Yalçın, *"Block Ciphers — Focus on the Linear Layer (feat. PRIDE)"*（CRYPTO 2014，2014；库内 slug `albrecht2014pride`）。
- **原始链接**：https://eprint.iacr.org/2014/453
- **关联算法**：`pride`｜分类：`1.1-K`。
- **严格边界**：Verifies PRIDE-64 involutive 4-bit S-box and 2-round unified SPN CP-SAT optimal differential trail (-5.0).

## 2. 论文核心要点
- **核心摘要与技术贡献**：Designs the 64-bit bitsliced involutive SPN cipher PRIDE optimized for 8-bit microcontrollers through decomposed branch-number-4 linear layers L0..L3.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch20.py::repro_albrecht2014pride`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.866s`（命令：`symagent repro-paper albrecht2014pride`）。
- **实测核心指标**：
  - `sbox_involutive`: `True`
  - `pride_2r_status`: `optimal`
  - `pride_2r_prob_log2`: `-5.0`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- PRIDE-64/128 (CRYPTO 2014) 将 64 位状态拆为 4 组 16 位交织通道，配合对合 4-bit S 盒与 4×4 线性矩阵 L0..L3；差分与线性 hull 聚类分析须严格区分首尾非标准白化轮。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper albrecht2014pride
symagent repro-paper albrecht2014pride --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch20.py`、`src/symagent/analysis/paper_repro_suite.py`

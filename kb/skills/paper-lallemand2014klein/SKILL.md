---
name: paper-lallemand2014klein
description: "Paper reproduction playbook for Virginie Lallemand, María Naya-Plasencia (2014, lallemand2014klein) - Cryptanalysis of KLEIN"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, KLEIN, differential-spn, lallemand2014klein]
---

# 论文复现指南：Cryptanalysis of KLEIN（2014）

## 1. 论文信息与边界声明
- **论文**：Virginie Lallemand, María Naya-Plasencia, *"Cryptanalysis of KLEIN"*（FSE 2014 (LNCS 8540, pp. 451-470)，2014；库内 slug `lallemand2014klein`）。
- **原始链接**：https://doi.org/10.1007/978-3-662-46706-0_23
- **关联算法**：`klein`｜分类：`differential/spn`。
- **严格边界**：Exact proof of KLEIN MixNibbles 1-byte MDS branch number 5, 2-round CP-SAT linear bound, and KLEIN-80 16-round verification.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Presents improved single-key truncated differential attacks on KLEIN reaching 8/12 rounds of KLEIN-64 (T=2^45.5, D=2^34.3) and 10/16 rounds of KLEIN-80 (T=2^66.5).

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch17.py::repro_lallemand2014klein`（确定性实时计算与自动断言核验）。
- **实测耗时**：`2.137s`（命令：`symagent repro-paper lallemand2014klein`）。
- **实测核心指标**：
  - `mixnibbles_exact_1byte_branch_number`: `5`
  - `klein64_2r_linear_prob_log2`: `-5.0`
  - `klein80_16r_roundtrip_ok`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- KLEIN-64/80/96 采用 4-bit 对合 S 盒与 AES 同源 MixNibbles（GF(2^8) 上 2×2 MDS 矩阵），且密钥调度每轮对半交换并 Feistel 异或轮常量。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper lallemand2014klein
symagent repro-paper lallemand2014klein --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch17.py`、`src/symagent/analysis/paper_repro_suite.py`

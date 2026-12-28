---
name: paper-zhao2015pride-diff
description: "Paper reproduction playbook for Bohan Yang, Gaoli Wang, Qingju Wang, Wenling Wu (2015, zhao2015pride-diff) - Differential Cryptanalysis of 18-Round PRIDE"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, PRIDE, 1.1-A, zhao2015pride-diff]
---

# 论文复现指南：Differential Cryptanalysis of 18-Round PRIDE（2015）

## 1. 论文信息与边界声明
- **论文**：Bohan Yang, Gaoli Wang, Qingju Wang, Wenling Wu, *"Differential Cryptanalysis of 18-Round PRIDE"*（FSE 2015 / ePrint 2015/526，2015；库内 slug `zhao2015pride-diff`）。
- **原始链接**：https://eprint.iacr.org/2015/526
- **关联算法**：`pride`｜分类：`1.1-A`。
- **严格边界**：Computes 3-round PRIDE-64 CP-SAT differential hull lower bound across decomposed L0..L3 linear layers.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Constructs improved differential trails through PRIDE's L0..L3 linear layers to mount a single-key differential key-recovery attack on 18/20 rounds.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch20.py::repro_zhao2015pride_diff`（确定性实时计算与自动断言核验）。
- **实测耗时**：`3.159s`（命令：`symagent repro-paper zhao2015pride-diff`）。
- **实测核心指标**：
  - `rounds`: `3`
  - `best_log2`: `-8.0`
  - `hull_lb_log2`: `-7.607683`
  - `trail_count`: `5`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- PRIDE-64/128 (CRYPTO 2014) 将 64 位状态拆为 4 组 16 位交织通道，配合对合 4-bit S 盒与 4×4 线性矩阵 L0..L3；差分与线性 hull 聚类分析须严格区分首尾非标准白化轮。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper zhao2015pride-diff
symagent repro-paper zhao2015pride-diff --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch20.py`、`src/symagent/analysis/paper_repro_suite.py`

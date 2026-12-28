---
name: paper-biham1991feal-diff
description: "Paper reproduction playbook for Eli Biham, Adi Shamir (1991, biham1991feal-diff) - Differential Cryptanalysis of Feal and N-Hash"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, FEAL, differential-landmark, biham1991feal-diff]
---

# 论文复现指南：Differential Cryptanalysis of Feal and N-Hash（1991）

## 1. 论文信息与边界声明
- **论文**：Eli Biham, Adi Shamir, *"Differential Cryptanalysis of Feal and N-Hash"*（EUROCRYPT 1991 (LNCS 547, pp. 1-16)，1991；库内 slug `biham1991feal-diff`）。
- **原始链接**：https://doi.org/10.1007/3-540-46416-6_1
- **关联算法**：`feal`｜分类：`differential/landmark`。
- **严格边界**：Live reproduction of Biham & Shamir's exact probability-1 FEAL f-function differential (0x80800000 -> 0x02000000) and 2-round FEAL-4 prob-1 characteristic.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Applies differential cryptanalysis to break full FEAL-4 in 20 chosen plaintexts and full FEAL-8 in 2,000 chosen plaintexts (and up to 31 rounds of FEAL-N faster than exhaustive search).

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch16.py::repro_biham1991feal_diff`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.012s`（命令：`symagent repro-paper biham1991feal-diff`）。
- **实测核心指标**：
  - `f_0x80800000_to_0x02000000_prob1`: `1024/1024`
  - `feal4_2round_prob1_characteristic`: `1024/1024`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- FEAL-4/FEAL-8 的 f 函数末步旋转 2 位且带 0/1 进位常量 (S0/S1)，历史线性与差分破译对端序与初始/终末白化异或顺序极为敏感。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper biham1991feal-diff
symagent repro-paper biham1991feal-diff --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch16.py`、`src/symagent/analysis/paper_repro_suite.py`

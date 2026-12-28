---
name: paper-biham1993diff-book
description: "Paper reproduction playbook for Eli Biham, Adi Shamir (1993, biham1993diff-book) - Differential Cryptanalysis of the Data Encryption Standard"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, DES, FEAL, textbook-differential, biham1993diff-book]
---

# 论文复现指南：Differential Cryptanalysis of the Data Encryption Standard（1993）

## 1. 论文信息与边界声明
- **论文**：Eli Biham, Adi Shamir, *"Differential Cryptanalysis of the Data Encryption Standard"*（Springer-Verlag (ISBN 978-1-4613-9314-6)，1993；库内 slug `biham1993diff-book`）。
- **原始链接**：https://doi.org/10.1007/978-1-4613-9314-6
- **关联算法**：`des`, `feal`｜分类：`textbook/differential`。
- **严格边界**：Live verification of classic Biham-Shamir probability-1 FEAL differential characteristic across 256 samples.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Definitive monograph on Differential Cryptanalysis detailing full 16-round DES cryptanalysis (2^47 chosen plaintexts), FEAL-4/8, Khafre, REDOC-II, LOKI, and S-box DDT design criteria.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch18.py::repro_biham1993diff_book`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper biham1993diff-book`）。
- **实测核心指标**：
  - `feal_prob1_diff_256`: `256`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- FEAL-4/FEAL-8 的 f 函数末步旋转 2 位且带 0/1 进位常量 (S0/S1)，历史线性与差分破译对端序与初始/终末白化异或顺序极为敏感。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper biham1993diff-book
symagent repro-paper biham1993diff-book --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch18.py`、`src/symagent/analysis/paper_repro_suite.py`

---
name: paper-dobraunig2016kiasu
description: "Paper reproduction playbook for Christoph Dobraunig, Maria Eichlseder, Florian Mendel (2016, dobraunig2016kiasu) - Cryptanalysis of KIASU-BC"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, KIASU-BC, AES, 1.1-G, dobraunig2016kiasu]
---

# 论文复现指南：Cryptanalysis of KIASU-BC（2016）

## 1. 论文信息与边界声明
- **论文**：Christoph Dobraunig, Maria Eichlseder, Florian Mendel, *"Cryptanalysis of KIASU-BC"*（FSE 2016, LNCS 9783, pp. 342-357，2016；库内 slug `dobraunig2016kiasu`）。
- **原始链接**：https://doi.org/10.1007/978-3-662-52993-5_17
- **关联算法**：`kiasu-bc`, `aes`｜分类：`1.1-G`。
- **严格边界**：Verifies KIASU-BC=AES-128 at T=0 and confirms static upper-two-row tweak injection structure.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Presents related-tweak Demirci-Selcuk meet-in-the-middle and impossible-differential attacks breaking 8 of 10 rounds of CAESAR tweakable block cipher KIASU-BC by exploiting static upper-row tweak injection.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch19.py::repro_dobraunig2016kiasu`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper dobraunig2016kiasu`）。
- **实测核心指标**：
  - `tweak_zero_equals_aes128`: `True`
  - `lower_two_rows_identically_zero`: `True`
  - `active_tweak_bytes_per_round`: `8`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper dobraunig2016kiasu
symagent repro-paper dobraunig2016kiasu --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch19.py`、`src/symagent/analysis/paper_repro_suite.py`

---
name: paper-biryukov2022-cham-dl
description: "Paper reproduction playbook for Alex Biryukov, Baptiste Lambin, Aleksei Udovenko (2022, biryukov2022cham-dl) - Differential-Linear Cryptanalysis of CHAM"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, CHAM, 2.1-dl, biryukov2022cham-dl]
---

# 论文复现指南：Differential-Linear Cryptanalysis of CHAM（2022）

## 1. 论文信息与边界声明
- **论文**：Alex Biryukov, Baptiste Lambin, Aleksei Udovenko, *"Differential-Linear Cryptanalysis of CHAM"*（SAC 2022 / IACR Cryptology ePrint Archive 2022，2022；库内 slug `biryukov2022cham-dl`）。
- **原始链接**：https://eprint.iacr.org/2022/1394
- **关联算法**：`cham`｜分类：`2.1/dl`。
- **严格边界**：严格边界：验证修订版 CHAM-64/128 88 轮参考实现双向一致性，不含 58 轮 2^118 差分-线性密钥恢复。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Applies automated differential-linear and partitioning cryptanalysis to the revised CHAM family (CHAM-64/128, CHAM-128/128, CHAM-128/256), achieving single-key attacks up to 46–58 rounds.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch14.py::_repro_530_biryukov2022_cham_dl`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper biryukov2022cham-dl`）。
- **实测核心指标**：
  - `cham64_128_roundtrip_ok`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper biryukov2022cham-dl
symagent repro-paper biryukov2022cham-dl --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch14.py`、`src/symagent/analysis/paper_repro_suite.py`

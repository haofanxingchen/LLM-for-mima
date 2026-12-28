---
name: paper-kocher1999dpa
description: "Paper reproduction playbook for Paul Kocher, Joshua Jaffe, Benjamin Jun (1999, kocher1999dpa) - Differential Power Analysis"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, DES, 2.2-G, kocher1999dpa]
---

# 论文复现指南：Differential Power Analysis（1999）

## 1. 论文信息与边界声明
- **论文**：Paul Kocher, Joshua Jaffe, Benjamin Jun, *"Differential Power Analysis"*（CRYPTO 1999, LNCS 1666, pp. 388-397，1999；库内 slug `kocher1999dpa`）。
- **原始链接**：https://doi.org/10.1007/3-540-48405-1_25
- **关联算法**：`aes`, `des`｜分类：`2.2-G`。
- **严格边界**：Simulated noisy LSB power traces demonstrating live Difference-of-Means DPA secret key-byte recovery on AES SubBytes.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Introduces Simple Power Analysis (SPA) and Differential Power Analysis (DPA), demonstrating practical secret key extraction from physical cryptographic hardware via statistical power-consumption differences.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch19.py::repro_kocher1999dpa`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.024s`（命令：`symagent repro-paper kocher1999dpa`）。
- **实测核心指标**：
  - `secret_key_byte`: `0x5a`
  - `recovered_key_byte`: `0x5a`
  - `peak_difference_of_means`: `1.0591`
  - `traces`: `400`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper kocher1999dpa
symagent repro-paper kocher1999dpa --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch19.py`、`src/symagent/analysis/paper_repro_suite.py`

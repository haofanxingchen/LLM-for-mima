---
name: paper-dunkelman2010aes-mitm
description: "Paper reproduction playbook for Orr Dunkelman, Nathan Keller, Adi Shamir (2010, dunkelman2010aes-mitm) - Improved Single-Key Attacks on 8-Round AES-192 and AES-256"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, MIDORI, LED, mitm-landmark, dunkelman2010aes-mitm]
---

# 论文复现指南：Improved Single-Key Attacks on 8-Round AES-192 and AES-256（2010）

## 1. 论文信息与边界声明
- **论文**：Orr Dunkelman, Nathan Keller, Adi Shamir, *"Improved Single-Key Attacks on 8-Round AES-192 and AES-256"*（ASIACRYPT 2010 (LNCS 6477, pp. 158-176)，2010；库内 slug `dunkelman2010aes-mitm`）。
- **原始链接**：https://doi.org/10.1007/978-3-642-17373-8_10
- **关联算法**：`aes`, `midori`, `led`｜分类：`mitm/landmark`。
- **严格边界**：Automated CipherDAG MitM dependency verification on AES-like SPN ciphers (MIDORI-64 and LED-64).

## 2. 论文核心要点
- **核心摘要与技术贡献**：Introduces differential enumeration and multiset representation to drastically cut memory of Demirci-Selçuk MitM attacks on 7-round AES-128 and 8-round AES-192/256.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch18.py::repro_dunkelman2010aes_mitm`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.074s`（命令：`symagent repro-paper dunkelman2010aes-mitm`）。
- **实测核心指标**：
  - `midori_3r_mitm_verified`: `True`
  - `led_3r_mitm_verified`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper dunkelman2010aes-mitm
symagent repro-paper dunkelman2010aes-mitm --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch18.py`、`src/symagent/analysis/paper_repro_suite.py`

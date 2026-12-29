---
name: paper-nageler2026zip-tosc
description: "Paper reproduction playbook for Marcel Nageler, Debasmita Chakraborty, Simon Scherer, Maria Eichlseder (2026, nageler2026zip-tosc) - Key Recovery Attacks on ZIP Ciphers: Application to ZIP-AES and ZIP-GIFT"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, differential, nageler2026zip-tosc]
---

# 论文复现指南：Key Recovery Attacks on ZIP Ciphers: Application to ZIP-AES and ZIP-GIFT（2026）

## 1. 论文信息与边界声明
- **论文**：Marcel Nageler, Debasmita Chakraborty, Simon Scherer, Maria Eichlseder, *"Key Recovery Attacks on ZIP Ciphers: Application to ZIP-AES and ZIP-GIFT"*（ToSC 2026(2)，2026；库内 slug `nageler2026zip-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.a0lmpak8nny
- **关联算法**：`aes`｜分类：`differential`。
- **严格边界**：ToSC 2026 ZIP-AES two-branch XOR-of-permutations PRF avalanche audit

## 2. 论文核心要点
- **核心摘要与技术贡献**：Presents the first dedicated key-recovery cryptanalysis of ZIP-constructed PRFs (ZIP-AES and ZIP-GIFT), combining meet-in-the-middle and differential techniques across compressed two-branch structures.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch29.py::repro_nageler2026zip_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper nageler2026zip-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `nageler2026zip-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `ToSC 2026 Nageler et al. ZIP-AES two-branch sum-of-permutations PRF construction & 1-bit avalanche verified`
  - `metrics`: `{'zip_aes_1bit_hd': 67, 'y0_prefix': '2b020bce89638aee'}`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper nageler2026zip-tosc
symagent repro-paper nageler2026zip-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch29.py`、`src/symagent/analysis/paper_repro_suite.py`

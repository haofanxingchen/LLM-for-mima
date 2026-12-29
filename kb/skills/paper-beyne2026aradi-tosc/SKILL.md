---
name: paper-beyne2026aradi-tosc
description: "Paper reproduction playbook for Tim Beyne, Addie Neyt, Anum Sajjad (2026, beyne2026aradi-tosc) - Differential Cryptanalysis of ARADI"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, PRESENT, GIFT, SKINNY, differential, beyne2026aradi-tosc]
---

# 论文复现指南：Differential Cryptanalysis of ARADI（2026）

## 1. 论文信息与边界声明
- **论文**：Tim Beyne, Addie Neyt, Anum Sajjad, *"Differential Cryptanalysis of ARADI"*（IACR ToSC 2026(3)，2026；库内 slug `beyne2026aradi-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.avomjbv793gq
- **关联算法**：`present`, `gift`, `skinny`｜分类：`differential`。
- **严格边界**：ToSC 2026 ARADI 4-bit Toffoli S-box bijection & DDT=4 verification

## 2. 论文核心要点
- **核心摘要与技术贡献**：Presents automated differential trail search and key-recovery attacks on the NSA-designed 128-bit low-latency memory-encryption cipher ARADI, analyzing its Toffoli S-box and linear layer.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch28.py::repro_beyne2026aradi_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper beyne2026aradi-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `beyne2026aradi-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `NSA ARADI 4-bit Toffoli S-box verified bijective with exact DDT differential uniformity = 4`
  - `metrics`: `{'sbox_bijective': True, 'diff_uniformity': 4, 'toffoli_gates': 4}`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper beyne2026aradi-tosc
symagent repro-paper beyne2026aradi-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch28.py`、`src/symagent/analysis/paper_repro_suite.py`

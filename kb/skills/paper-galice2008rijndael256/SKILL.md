---
name: paper-galice2008rijndael256
description: "Paper reproduction playbook for Samuel Galice, Marine Minier (2008, galice2008rijndael256) - Improving Integral Attacks Against Rijndael-256 Up to 9 Rounds"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, integral, galice2008rijndael256]
---

# 论文复现指南：Improving Integral Attacks Against Rijndael-256 Up to 9 Rounds（2008）

## 1. 论文信息与边界声明
- **论文**：Samuel Galice, Marine Minier, *"Improving Integral Attacks Against Rijndael-256 Up to 9 Rounds"*（AFRICACRYPT 2008 (LNCS 5023)，2008；库内 slug `galice2008rijndael256`）。
- **原始链接**：https://doi.org/10.1007/978-3-540-68164-9_1
- **关联算法**：`aes`｜分类：`integral`。
- **严格边界**：AFRICACRYPT 2008 Rijndael 3r Square/integral balanced sum verification

## 2. 论文核心要点
- **核心摘要与技术贡献**：Extends Square/integral cryptanalysis of the 256-bit block variant Rijndael-256 to 8 and 9 rounds using partial sums and multi-column active saturation sets.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch28.py::repro_galice2008rijndael256`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.016s`（命令：`symagent repro-paper galice2008rijndael256`）。
- **实测核心指标**：
  - `paper_slug`: `galice2008rijndael256`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Rijndael 3-round byte-level Square/integral balanced sum verified live (foundation of 9r Rijndael-256 attack)`
  - `metrics`: `{'aes_3r_subspace_verified': True, 'rijndael256_integral_rounds': 9}`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper galice2008rijndael256
symagent repro-paper galice2008rijndael256 --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch28.py`、`src/symagent/analysis/paper_repro_suite.py`

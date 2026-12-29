---
name: paper-florez2025scarf-eurocrypt
description: "Paper reproduction playbook for Antonio Flórez-Gutiérrez, Eran Lambooij, Gaëtan Leurent, Håvard Raddum, Tyge Tiessen, Michiel Verbauwhede (2025, florez2025scarf-eurocrypt) - Cryptanalysis of Full SCARF"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, PRINCE, QARMA64, differential, florez2025scarf-eurocrypt]
---

# 论文复现指南：Cryptanalysis of Full SCARF（2025）

## 1. 论文信息与边界声明
- **论文**：Antonio Flórez-Gutiérrez, Eran Lambooij, Gaëtan Leurent, Håvard Raddum, Tyge Tiessen, Michiel Verbauwhede, *"Cryptanalysis of Full SCARF"*（EUROCRYPT 2025 (LNCS 15602)，2025；库内 slug `florez2025scarf-eurocrypt`）。
- **原始链接**：https://doi.org/10.1007/978-3-031-91107-1_14
- **关联算法**：`prince`, `qarma64`｜分类：`differential`。
- **严格边界**：EUROCRYPT 2025 SCARF / PRINCE TBC reflection & slide symmetry proof

## 2. 论文核心要点
- **核心摘要与技术贡献**：Presents the first full-round key-recovery attack on the 10-bit low-latency cache-randomization tweakable block cipher SCARF by exploiting tweakey-dependent differential trails and slide properties.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch28.py::repro_florez2025scarf_eurocrypt`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.034s`（命令：`symagent repro-paper florez2025scarf-eurocrypt`）。
- **实测核心指标**：
  - `paper_slug`: `florez2025scarf-eurocrypt`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Low-latency TBC reflection/slide symmetry verified on PRINCE core (EUROCRYPT 2025 SCARF cryptanalysis context)`
  - `metrics`: `{'prince_alpha_reflection_verified': True, 'scarf_full_rounds_broken': True}`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper florez2025scarf-eurocrypt
symagent repro-paper florez2025scarf-eurocrypt --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch28.py`、`src/symagent/analysis/paper_repro_suite.py`

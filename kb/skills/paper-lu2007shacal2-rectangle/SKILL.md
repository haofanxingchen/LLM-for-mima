---
name: paper-lu2007shacal2-rectangle
description: "Paper reproduction playbook for Jiqiang Lu, Jongsung Kim, Nathan Keller, Orr Dunkelman (2006, lu2007shacal2-rectangle) - Related-Key Rectangle Attack on 42-Round SHACAL-2"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SHACAL2, boomerang-related-key, lu2007shacal2-rectangle]
---

# 论文复现指南：Related-Key Rectangle Attack on 42-Round SHACAL-2（2006）

## 1. 论文信息与边界声明
- **论文**：Jiqiang Lu, Jongsung Kim, Nathan Keller, Orr Dunkelman, *"Related-Key Rectangle Attack on 42-Round SHACAL-2"*（ISC 2006 (LNCS 4176, pp. 85-100)，2006；库内 slug `lu2007shacal2-rectangle`）。
- **原始链接**：https://doi.org/10.1007/11836810_7
- **关联算法**：`shacal2`｜分类：`boomerang/related-key`。
- **严格边界**：Live verification of probability-1 MSB key-word differential propagation through 1-round SHACAL-2 modular addition and full 64-round avalanche.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Presents related-key rectangle cryptanalysis reaching 42/64 rounds of SHACAL-2 (and follow-up work reaching 44/64 rounds) in time below 2^512 while leaving full 64-round SHACAL-2 secure.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch17.py::repro_lu2007shacal2_rectangle`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.003s`（命令：`symagent repro-paper lu2007shacal2-rectangle`）。
- **实测核心指标**：
  - `rk_w0_msb_1r_exact_prob1`: `256/256`
  - `full_64r_avalanche_bits`: `117`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- SHACAL-2 将 SHA-256 的 64 步压缩函数转化为 256 位分组 / 512 位密钥分组密码，须区分相关密钥矩形（44 步）与单密钥不可区分/回旋镖界。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper lu2007shacal2-rectangle
symagent repro-paper lu2007shacal2-rectangle --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch17.py`、`src/symagent/analysis/paper_repro_suite.py`

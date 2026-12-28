---
name: paper-kelsey1996tea-equivalent
description: "Paper reproduction playbook for John Kelsey, Bruce Schneier, David Wagner (1996, kelsey1996tea-equivalent) - Key-Schedule Cryptanalysis of IDEA, G-DES, GOST, SAFER, and TEA Equivalent Keys"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, TEA, IDEA, SAFER, MAGMA, related-key, kelsey1996tea-equivalent]
---

# 论文复现指南：Key-Schedule Cryptanalysis of IDEA, G-DES, GOST, SAFER, and TEA Equivalent Keys（1996）

## 1. 论文信息与边界声明
- **论文**：John Kelsey, Bruce Schneier, David Wagner, *"Key-Schedule Cryptanalysis of IDEA, G-DES, GOST, SAFER, and TEA Equivalent Keys"*（CRYPTO 1996 (LNCS 1109)，1996；库内 slug `kelsey1996tea-equivalent`）。
- **原始链接**：https://doi.org/10.1007/3-540-68697-5_19
- **关联算法**：`tea`, `idea`, `safer`, `magma`｜分类：`related-key`。
- **严格边界**：Live full-64-round TEA 4x equivalent-key class proof (128->126 bits).

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch25.py::repro_kelsey1996tea_equivalent`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.002s`（命令：`symagent repro-paper kelsey1996tea-equivalent`）。
- **实测核心指标**：
  - `paper_slug`: `kelsey1996tea-equivalent`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Live full-64-round TEA 4x equivalent-key class verified bit-identical across 16 plaintexts`
  - `metrics`: `{'equivalent_keys': 4, 'effective_key_bits': 126}`

## 4. 复现注意事项与易错陷阱
- SAFER K-64 交替使用模 257 指数盒 45^x 与对数盒 log_45(x) 搭配 2-PHT 扩散；注意 45^(x^128) = -45^x (mod 257) 导致 EXP 盒 XOR 差分均匀度高达 128，但字节级模加/异或混合抵消了简单差分。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper kelsey1996tea-equivalent
symagent repro-paper kelsey1996tea-equivalent --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch25.py`、`src/symagent/analysis/paper_repro_suite.py`

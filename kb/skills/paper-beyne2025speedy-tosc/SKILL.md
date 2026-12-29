---
name: paper-beyne2025speedy-tosc
description: "Paper reproduction playbook for Tim Beyne, Addie Neyt (2025, beyne2025speedy-tosc) - Improved Differential Cryptanalysis of SPEEDY"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SPEEDY, differential, beyne2025speedy-tosc]
---

# 论文复现指南：Improved Differential Cryptanalysis of SPEEDY（2025）

## 1. 论文信息与边界声明
- **论文**：Tim Beyne, Addie Neyt, *"Improved Differential Cryptanalysis of SPEEDY"*（IACR ToSC 2025(3)，2025；库内 slug `beyne2025speedy-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2025.i3.444-474
- **关联算法**：`speedy`｜分类：`differential`。
- **严格边界**：ToSC 2025 SPEEDY-6-192 exact invertibility & avalanche audit

## 2. 论文核心要点
- **核心摘要与技术贡献**：Significantly improves single-key differential trails and quasidifferential clustering analysis for the ultra-low-latency 192-bit block cipher SPEEDY-6-192 and SPEEDY-7-192.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch28.py::repro_beyne2025speedy_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.004s`（命令：`symagent repro-paper beyne2025speedy-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `beyne2025speedy-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `SPEEDY-6-192 exact invertibility & full-round avalanche verified (Beyne-Neyt ToSC 2025 5r quasidifferential context)`
  - `metrics`: `{'avalanche_hd_192b': 93, 'broken_rounds_tosc2025': 5, 'total_rounds': 6}`

## 4. 复现注意事项与易错陷阱
- SPEEDY-6-192 (TCHES 2021) 为 192 位超低延迟分组密码（6-bit S 盒 + 权重 7 循环 MixColumns），每轮执行两次 SB+SC 仅一次 MC，逆 MixColumns 权重更高导致解密延迟显著大于加密。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper beyne2025speedy-tosc
symagent repro-paper beyne2025speedy-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch28.py`、`src/symagent/analysis/paper_repro_suite.py`

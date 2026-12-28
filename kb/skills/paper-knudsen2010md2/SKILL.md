---
name: paper-knudsen2010md2
description: "Paper reproduction playbook for Lars R. Knudsen, John Erik Mathiassen, Frédéric Muller, Søren S. Thomsen (2010, knudsen2010md2) - Cryptanalysis of MD2"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, MD2, 1.1-H, knudsen2010md2]
---

# 论文复现指南：Cryptanalysis of MD2（2010）

## 1. 论文信息与边界声明
- **论文**：Lars R. Knudsen, John Erik Mathiassen, Frédéric Muller, Søren S. Thomsen, *"Cryptanalysis of MD2"*（Journal of Cryptology, Vol. 23(1), pp. 72-90, 2010，2010；库内 slug `knudsen2010md2`）。
- **原始链接**：https://doi.org/10.1007/s00145-009-9054-1
- **关联算法**：`md2`｜分类：`1.1-H`。
- **严格边界**：Audits the MD2 RFC 1319 pi-derived 8-bit S-box (DU, NL, fixed points) alongside official KATs.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Improves preimage attacks on full MD2 to 2^73 time and constructs the first collision attack on full 18-round MD2 faster than the 2^64 birthday bound (2^63.3 compression calls).

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch19.py::repro_knudsen2010md2`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.072s`（命令：`symagent repro-paper knudsen2010md2`）。
- **实测核心指标**：
  - `rfc1319_kat_ok`: `True`
  - `md2_sbox_du`: `10`
  - `md2_sbox_nl`: `90`
  - `md2_sbox_fixed_points`: `0`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper knudsen2010md2
symagent repro-paper knudsen2010md2 --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch19.py`、`src/symagent/analysis/paper_repro_suite.py`

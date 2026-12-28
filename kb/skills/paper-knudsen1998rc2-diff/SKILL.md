---
name: paper-knudsen1998rc2-diff
description: "Paper reproduction playbook for Lars R. Knudsen, Vincent Rijmen, Ronald L. Rivest, Matthew J. B. Robshaw (1998, knudsen1998rc2-diff) - On the Design and Security of RC2"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, RC2, 1.1-A, knudsen1998rc2-diff]
---

# 论文复现指南：On the Design and Security of RC2（1998）

## 1. 论文信息与边界声明
- **论文**：Lars R. Knudsen, Vincent Rijmen, Ronald L. Rivest, Matthew J. B. Robshaw, *"On the Design and Security of RC2"*（FSE 1998, LNCS 1372, pp. 206-221，1998；库内 slug `knudsen1998rc2-diff`）。
- **原始链接**：https://doi.org/10.1007/3-540-69710-1_14
- **关联算法**：`rc2`｜分类：`1.1-A`。
- **严格边界**：Verifies RFC 2268 RC2 official KATs and exact FWHT+ANF audit of the 8-bit PITABLE S-box.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Presents comprehensive single-key differential and linear cryptanalysis of RC2 (RFC 2268), finding 12-round differential characteristics and analyzing the security contribution of the two Mashing rounds.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch19.py::repro_knudsen1998rc2_diff`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.067s`（命令：`symagent repro-paper knudsen1998rc2-diff`）。
- **实测核心指标**：
  - `rfc2268_kats_ok`: `True`
  - `pitable_du`: `12`
  - `pitable_nl`: `94`
  - `pitable_deg`: `7`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper knudsen1998rc2-diff
symagent repro-paper knudsen1998rc2-diff --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch19.py`、`src/symagent/analysis/paper_repro_suite.py`

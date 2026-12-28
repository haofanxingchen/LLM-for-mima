---
name: paper-luykx2016blake2x-indiff
description: "Paper reproduction playbook for Atul Luykx, Bart Mennink, Samuel Neves (2016, luykx2016blake2x-indiff) - Indifferentiability and Domain-Separation Security of Parameterized BLAKE2X"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, BLAKE2X, BLAKE2S, BLAKE2BP, hash-xof, luykx2016blake2x-indiff]
---

# 论文复现指南：Indifferentiability and Domain-Separation Security of Parameterized BLAKE2X（2016）

## 1. 论文信息与边界声明
- **论文**：Atul Luykx, Bart Mennink, Samuel Neves, *"Indifferentiability and Domain-Separation Security of Parameterized BLAKE2X"*（IACR ePrint 2016/1045，2016；库内 slug `luykx2016blake2x-indiff`）。
- **原始链接**：https://eprint.iacr.org/2016/1045
- **关联算法**：`blake2x`, `blake2s`, `blake2bp`｜分类：`hash-xof`。
- **严格边界**：BLAKE2Xs vs standard BLAKE2s domain-separation check.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch25.py::repro_luykx2016blake2x_indiff`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper luykx2016blake2x-indiff`）。
- **实测核心指标**：
  - `paper_slug`: `luykx2016blake2x-indiff`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `BLAKE2Xs parameter block strictly domain-separates XOF from standard BLAKE2s`
  - `metrics`: `{'distinct_from_blake2s': True}`

## 4. 复现注意事项与易错陷阱
- BLAKE2Xs (2016) 将 16-bit xof_length 写入参数块 P[3]（未知长度写 0xFFFF），其任意长度输出与标准截断 BLAKE2s 完全域分离，不可混用。
- BLAKE2bp (RFC 7693) 为 4 路并行树哈希（fanout=4, depth=2, inner_size=64, 128B 轮询条带），末叶节点（offset=3）与深度 1 根节点均须置 last_node=True，结果与串行 BLAKE2b 完全域分离。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper luykx2016blake2x-indiff
symagent repro-paper luykx2016blake2x-indiff --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch25.py`、`src/symagent/analysis/paper_repro_suite.py`

---
name: paper-luykx2016blake2-tree
description: "Paper reproduction playbook for Atul Luykx, Bart Mennink, Samuel Neves (2016, luykx2016blake2-tree) - Security Analysis of BLAKE2's Parallel Tree Hashing Modes (BLAKE2bp / BLAKE2sp)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, BLAKE2BP, BLAKE2SP, 1.3-A, luykx2016blake2-tree]
---

# 论文复现指南：Security Analysis of BLAKE2's Parallel Tree Hashing Modes (BLAKE2bp / BLAKE2sp)（2016）

## 1. 论文信息与边界声明
- **论文**：Atul Luykx, Bart Mennink, Samuel Neves, *"Security Analysis of BLAKE2's Parallel Tree Hashing Modes (BLAKE2bp / BLAKE2sp)"*（IACR ePrint 2016/275，2016；库内 slug `luykx2016blake2-tree`）。
- **原始链接**：https://eprint.iacr.org/2016/275
- **关联算法**：`blake2bp`, `blake2sp`｜分类：`1.3-A`。
- **严格边界**：Verifies deep multi-stripe 1-bit avalanche across all 4 BLAKE2bp & 8 BLAKE2sp tree leaves.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch23.py::repro_luykx2016blake2_tree`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper luykx2016blake2-tree`）。
- **实测核心指标**：
  - `paper_slug`: `luykx2016blake2-tree`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Multi-stripe 4-leaf BLAKE2bp & 8-leaf BLAKE2sp tree avalanche verified`
  - `metrics`: `{'bp_avalanche_512': 251, 'sp_avalanche_256': 124}`

## 4. 复现注意事项与易错陷阱
- BLAKE2bp (RFC 7693) 为 4 路并行树哈希（fanout=4, depth=2, inner_size=64, 128B 轮询条带），末叶节点（offset=3）与深度 1 根节点均须置 last_node=True，结果与串行 BLAKE2b 完全域分离。
- BLAKE2sp (RFC 7693) 为 8 路并行树哈希（fanout=8, depth=2, inner_size=32, 64B 轮询条带），末叶节点（offset=7）与根节点须置 last_node=True，适合 32 位与 8-lane SIMD 平台。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper luykx2016blake2-tree
symagent repro-paper luykx2016blake2-tree --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch23.py`、`src/symagent/analysis/paper_repro_suite.py`

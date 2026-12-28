---
name: paper-aumasson2013blake2-acns
description: "Paper reproduction playbook for Jean-Philippe Aumasson, Samuel Neves, Zooko Wilcox-O'Hearn, Christian Winnerlein (2013, aumasson2013blake2-acns) - BLAKE2: Simpler, Smaller, Fast as MD5 (BLAKE2b, BLAKE2s, BLAKE2bp, BLAKE2sp)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, BLAKE2BP, BLAKE2SP, BLAKE2B, BLAKE2S, 1.3-A, aumasson2013blake2-acns]
---

# 论文复现指南：BLAKE2: Simpler, Smaller, Fast as MD5 (BLAKE2b, BLAKE2s, BLAKE2bp, BLAKE2sp)（2013）

## 1. 论文信息与边界声明
- **论文**：Jean-Philippe Aumasson, Samuel Neves, Zooko Wilcox-O'Hearn, Christian Winnerlein, *"BLAKE2: Simpler, Smaller, Fast as MD5 (BLAKE2b, BLAKE2s, BLAKE2bp, BLAKE2sp)"*（ACNS 2013 (LNCS 7954)，2013；库内 slug `aumasson2013blake2-acns`）。
- **原始链接**：https://doi.org/10.1007/978-3-642-38980-1_8
- **关联算法**：`blake2bp`, `blake2sp`, `blake2b`, `blake2s`｜分类：`1.3-A`。
- **严格边界**：Verifies 4-way BLAKE2bp-512 and 8-way BLAKE2sp-256 parallel tree digests.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch23.py::repro_aumasson2013blake2_acns`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper aumasson2013blake2-acns`）。
- **实测核心指标**：
  - `paper_slug`: `aumasson2013blake2-acns`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `BLAKE2bp (4-way 512b) and BLAKE2sp (8-way 256b) tree hashes verified`
  - `metrics`: `{'bp_prefix': 'b91a6b66ae87526c', 'sp_prefix': '70f75b58f1fecab8'}`

## 4. 复现注意事项与易错陷阱
- BLAKE2bp (RFC 7693) 为 4 路并行树哈希（fanout=4, depth=2, inner_size=64, 128B 轮询条带），末叶节点（offset=3）与深度 1 根节点均须置 last_node=True，结果与串行 BLAKE2b 完全域分离。
- BLAKE2sp (RFC 7693) 为 8 路并行树哈希（fanout=8, depth=2, inner_size=32, 64B 轮询条带），末叶节点（offset=7）与根节点须置 last_node=True，适合 32 位与 8-lane SIMD 平台。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper aumasson2013blake2-acns
symagent repro-paper aumasson2013blake2-acns --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch23.py`、`src/symagent/analysis/paper_repro_suite.py`

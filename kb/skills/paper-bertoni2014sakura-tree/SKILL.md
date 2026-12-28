---
name: paper-bertoni2014sakura-tree
description: "Paper reproduction playbook for Guido Bertoni, Joan Daemen, Michaël Peeters, Gilles Van Assche (2014, bertoni2014sakura-tree) - Sakura: A Flexible Coding for Tree Hashing (Foundation of ParallelHash)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, PARALLELHASH, 1.3-K, bertoni2014sakura-tree]
---

# 论文复现指南：Sakura: A Flexible Coding for Tree Hashing (Foundation of ParallelHash)（2014）

## 1. 论文信息与边界声明
- **论文**：Guido Bertoni, Joan Daemen, Michaël Peeters, Gilles Van Assche, *"Sakura: A Flexible Coding for Tree Hashing (Foundation of ParallelHash)"*（ACNS 2014 / LNCS 8479，2014；库内 slug `bertoni2014sakura-tree`）。
- **原始链接**：https://doi.org/10.1007/978-3-319-07536-5_14
- **关联算法**：`parallelhash`｜分类：`1.3-K`。
- **严格边界**：Verifies ParallelHash128 Sakura-style chunk-size B domain separation across B=8, 16, and 32.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Formalizes the Sakura tree-hashing coding framework proving indifferentiability from a random oracle for parallel sponge hashing.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch21.py::repro_bertoni2014sakura_tree`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.014s`（命令：`symagent repro-paper bertoni2014sakura-tree`）。
- **实测核心指标**：
  - `block_sizes_distinct`: `True`
  - `b8_hex`: `0c8919f63c11a66d`
  - `b16_hex`: `ad44d7c5d970e9c8`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- ParallelHash128/256 (SP 800-185 §6) 块大小 B 经 left_encode(B) 显式编入根海绵，不同 B 值输出完全域分离；叶节点必须调用空前缀 cSHAKE（等价于 SHAKE）。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper bertoni2014sakura-tree
symagent repro-paper bertoni2014sakura-tree --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch21.py`、`src/symagent/analysis/paper_repro_suite.py`

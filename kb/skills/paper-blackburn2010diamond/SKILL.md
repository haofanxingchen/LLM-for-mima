---
name: paper-blackburn2010diamond
description: "Paper reproduction playbook for Simon R. Blackburn, Douglas R. Stinson, Jalaj Upadhyay (2010, blackburn2010diamond) - The Complexity of Constructing Diamond Structures for Herding Hash Functions"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SHA256, MD5, 1.3-J, blackburn2010diamond]
---

# 论文复现指南：The Complexity of Constructing Diamond Structures for Herding Hash Functions（2010）

## 1. 论文信息与边界声明
- **论文**：Simon R. Blackburn, Douglas R. Stinson, Jalaj Upadhyay, *"The Complexity of Constructing Diamond Structures for Herding Hash Functions"*（ASIACRYPT 2010 / ePrint 2010/088，2010；库内 slug `blackburn2010diamond`）。
- **原始链接**：https://eprint.iacr.org/2010/088
- **关联算法**：`sha256`, `md5`｜分类：`1.3-J`。
- **严格边界**：Live 16-leaf Kelsey-Kohno diamond-tree construction and online Nostradamus prefix herding verified bit-for-bit.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Provides tight asymptotic and concrete bounds for constructing multi-collision diamond trees in Kelsey-Kohno Nostradamus herding attacks.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch20.py::repro_blackburn2010diamond`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.013s`（命令：`symagent repro-paper blackburn2010diamond`）。
- **实测核心指标**：
  - `method`: `kelsey-kohno-diamond-herding`
  - `state_bits`: `16`
  - `diamond_height_k`: `4`
  - `diamond_leaves`: `16`
  - `diamond_collisions_built`: `15`
  - `offline_compression_calls`: `9518`
  - `online_herding_calls`: `1501`
  - `online_speedup_vs_bruteforce`: `43.66`
  - `hit_leaf_index`: `12`
  - `committed_digest_hex`: `5f0f`
  - `herded_digest_hex`: `5f0f`
  - `verified`: `True`
  - `scope_boundary`: `Live 16-leaf Nostradamus diamond herding on 16-bit truncated Merkle-Damgard SHA-256; proves pre-commitment forgery with O(2^(n-k)) online work.`
  - `elapsed_seconds`: `0.0131`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper blackburn2010diamond
symagent repro-paper blackburn2010diamond --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch20.py`、`src/symagent/analysis/paper_repro_suite.py`

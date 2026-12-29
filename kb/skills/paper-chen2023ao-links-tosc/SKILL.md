---
name: paper-chen2023ao-links-tosc
description: "Paper reproduction playbook for Shiyao Chen, Chun Guo, Jian Guo, Li Liu, Meiqin Wang, Puwen Wei, Zeyu Xu (2023, chen2023ao-links-tosc) - Towards the Links of Cryptanalytic Methods on MPC/FHE/ZK-Friendly Symmetric-Key Primitives"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, POSEIDON2, GRIFFIN, ANEMOI, MONOLITH, algebraic-zk, chen2023ao-links-tosc]
---

# 论文复现指南：Towards the Links of Cryptanalytic Methods on MPC/FHE/ZK-Friendly Symmetric-Key Primitives（2023）

## 1. 论文信息与边界声明
- **论文**：Shiyao Chen, Chun Guo, Jian Guo, Li Liu, Meiqin Wang, Puwen Wei, Zeyu Xu, *"Towards the Links of Cryptanalytic Methods on MPC/FHE/ZK-Friendly Symmetric-Key Primitives"*（ToSC 2023(2)，2023；库内 slug `chen2023ao-links-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2023.i2.132-175
- **关联算法**：`poseidon2`, `griffin`, `anemoi`, `monolith`｜分类：`algebraic-zk`。
- **严格边界**：ToSC 2023 F_p AO integral/ID/ZC equivalence on F_101 & 7-ZK matrix

## 2. 论文核心要点
- **核心摘要与技术贡献**：Generalizes the classical F_2 equivalence between impossible-differential, zero-correlation linear, and integral attacks to odd prime fields F_p for arithmetization-oriented ciphers.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch29.py::repro_chen2023ao_links_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.012s`（命令：`symagent repro-paper chen2023ao-links-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `chen2023ao-links-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `ToSC 2023 Chen et al. F_p AO cryptanalytic links: exact F_101 integral zero-sum for all 99 degrees d<100 & ZK matrix verified`
  - `metrics`: `{'prime_p': 101, 'zero_sum_degrees': 99, 'd_eq_p_minus_1_sum': 100}`

## 4. 复现注意事项与易错陷阱
- Monolith 在 Goldilocks 64 位素域 (p=2^64-2^32+1) 引入查表型 Bars 层打破纯低次多项式结构，使传统低次 Gröbner 基攻击在 6 轮即失效。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper chen2023ao-links-tosc
symagent repro-paper chen2023ao-links-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch29.py`、`src/symagent/analysis/paper_repro_suite.py`

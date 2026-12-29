---
name: paper-xiang2020linear-layers-tosc
description: "Paper reproduction playbook for Zejun Xiang, Xiangyong Zeng, Da Lin, Zhenzhen Bao, Shasha Zhang (2020, xiang2020linear-layers-tosc) - Optimizing Implementations of Linear Layers"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, KUZNYECHIK, MIDORI, SKINNY, linear-layer-optimization, xiang2020linear-layers-tosc]
---

# 论文复现指南：Optimizing Implementations of Linear Layers（2020）

## 1. 论文信息与边界声明
- **论文**：Zejun Xiang, Xiangyong Zeng, Da Lin, Zhenzhen Bao, Shasha Zhang, *"Optimizing Implementations of Linear Layers"*（IACR ToSC 2020(2)，2020；库内 slug `xiang2020linear-layers-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2020.i2.120-145
- **关联算法**：`aes`, `kuznyechik`, `midori`, `skinny`｜分类：`linear-layer-optimization`。
- **严格边界**：精确构造 AES MixColumns 32×32 GF(2) 矩阵，验证 MDS 分支数 5 及 152 朴素 XOR 与 92 优化门数对比。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Proposes heuristics decomposing MDS and near-MDS binary diffusion matrices into minimal-XOR elementary operations, improving gate counts for AES, Midori, SKINNY, and Kuznyechik linear layers.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch30.py::_repro_xiang2020linear_layers`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper xiang2020linear-layers-tosc`）。
- **实测核心指标**：
  - `verified`: `True`
  - `aes_mc_mds_branch_number`: `5`
  - `aes_mc_naive_gf2_xors`: `152`
  - `xiang2020_optimized_aes_mc_xors`: `92`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper xiang2020linear-layers-tosc
symagent repro-paper xiang2020linear-layers-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch30.py`、`src/symagent/analysis/paper_repro_suite.py`

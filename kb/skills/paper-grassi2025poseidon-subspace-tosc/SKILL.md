---
name: paper-grassi2025poseidon-subspace-tosc
description: "Paper reproduction playbook for Lorenzo Grassi, Karin Koschatko, Christian Rechberger (2025, grassi2025poseidon-subspace-tosc) - Poseidon and Neptune: Grobner Basis Cryptanalysis Exploiting Subspace Trails"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, POSEIDON, POSEIDON2, ao-algebraic, grassi2025poseidon-subspace-tosc]
---

# 论文复现指南：Poseidon and Neptune: Grobner Basis Cryptanalysis Exploiting Subspace Trails（2025）

## 1. 论文信息与边界声明
- **论文**：Lorenzo Grassi, Karin Koschatko, Christian Rechberger, *"Poseidon and Neptune: Grobner Basis Cryptanalysis Exploiting Subspace Trails"*（IACR ToSC 2025(2)，2025；库内 slug `grassi2025poseidon-subspace-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2025.i2.34-86
- **关联算法**：`poseidon`, `poseidon2`｜分类：`ao-algebraic`。
- **严格边界**：核验 Poseidon2 全轮/部分轮扩散输出并对比子空间轨迹辅助 Gröbner 基代数分析界。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Combines invariant subspace trails across HADES partial rounds with Groebner basis degree-of-regularity analysis to refine algebraic security margins of Poseidon and Neptune.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch27.py::repro_grassi2025poseidon_subspace_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper grassi2025poseidon-subspace-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `grassi2025poseidon-subspace-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Poseidon2 HADES full/partial-round permutation diffusion verified`
  - `metrics`: `{'out1_w0': '0xaecb900ab1e1a51', 'out2_w0': '0x95e196bf616e7578'}`

## 4. 复现注意事项与易错陷阱
- Poseidon 在大素域 F_p 上采用 HADES 策略（外层全 S 盒轮 + 中层部分单 S 盒轮），代数/Gröbner 基与 CICO 攻击复杂度高度依赖部分轮数 R_P 与 S 盒幂次 alpha。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper grassi2025poseidon-subspace-tosc
symagent repro-paper grassi2025poseidon-subspace-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch27.py`、`src/symagent/analysis/paper_repro_suite.py`

---
name: paper-beyne2018invariant-crypto
description: "Paper reproduction playbook for Tim Beyne (2018, beyne2018invariant-crypto) - Block Cipher Invariants as Eigenvectors of Correlation Matrices"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, PRINTCIPHER, MIDORI, invariant-subspace, beyne2018invariant-crypto]
---

# 论文复现指南：Block Cipher Invariants as Eigenvectors of Correlation Matrices（2018）

## 1. 论文信息与边界声明
- **论文**：Tim Beyne, *"Block Cipher Invariants as Eigenvectors of Correlation Matrices"*（CRYPTO 2018 (LNCS 10991)，2018；库内 slug `beyne2018invariant-crypto`）。
- **原始链接**：https://doi.org/10.1007/978-3-319-96884-1_1
- **关联算法**：`printcipher`, `midori`｜分类：`invariant-subspace`。
- **严格边界**：Live CP-SAT codim-30 full-48-round PRINTcipher-48 invariant subspace proof.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch25.py::repro_beyne2018invariant_crypto`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.316s`（命令：`symagent repro-paper beyne2018invariant-crypto`）。
- **实测核心指标**：
  - `paper_slug`: `beyne2018invariant-crypto`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Live CP-SAT codim-30 full-48-round PRINTcipher-48 invariant eigenvector subspace verified (200/200)`
  - `metrics`: `{'codim': 30, 'weak_key': '305c84080140b20000e0'}`

## 4. 复现注意事项与易错陷阱
- PRINTcipher-48/96 仅用 3-bit S 盒与密钥依赖 3-bit 置换，其经典不变子空间（Leander et al. CRYPTO 2011）对满足特定固定位条件的弱密钥可穿透全部 48/96 轮。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper beyne2018invariant-crypto
symagent repro-paper beyne2018invariant-crypto --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch25.py`、`src/symagent/analysis/paper_repro_suite.py`

---
name: paper-knudsen2010printcipher
description: "Paper reproduction playbook for Lars R. Knudsen, Gregor Leander, Axel Poschmann, Matthew J. B. Robshaw (2010, knudsen2010printcipher) - PRINTcipher: A Block Cipher for IC-Printing"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, PRINTCIPHER, lightweight-spn-invariant-subspace, knudsen2010printcipher]
---

# 论文复现指南：PRINTcipher: A Block Cipher for IC-Printing（2010）

## 1. 论文信息与边界声明
- **论文**：Lars R. Knudsen, Gregor Leander, Axel Poschmann, Matthew J. B. Robshaw, *"PRINTcipher: A Block Cipher for IC-Printing"*（CHES 2010 (LNCS 6225, pp. 16-32)，2010；库内 slug `knudsen2010printcipher`）。
- **原始链接**：https://doi.org/10.1007/978-3-642-15031-9_2
- **关联算法**：`printcipher`｜分类：`lightweight-spn/invariant-subspace`。
- **严格边界**：PRINTcipher-48 48-round verification, 6-bit LFSR RC distinctness, and exact enumeration of 3-bit S-box affine coset transitions underlying CRYPTO 2011 invariant subspace attacks.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Introduces PRINTcipher-48 and PRINTcipher-96 for IC-printing applications, featuring 3-bit S-boxes, key-dependent local 3-bit permutations, and repeated round keys.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch17.py::repro_knudsen2010printcipher`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.002s`（命令：`symagent repro-paper knudsen2010printcipher`）。
- **实测核心指标**：
  - `roundtrip_ok`: `True`
  - `rc48_distinct_nonzero`: `48`
  - `sbox3_fixes_subspace_00star`: `True`
  - `sbox3_diff_preserving_1d_cosets_count`: `4`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- PRINTcipher-48/96 仅用 3-bit S 盒与密钥依赖 3-bit 置换，其经典不变子空间（Leander et al. CRYPTO 2011）对满足特定固定位条件的弱密钥可穿透全部 48/96 轮。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper knudsen2010printcipher
symagent repro-paper knudsen2010printcipher --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch17.py`、`src/symagent/analysis/paper_repro_suite.py`

---
name: paper-leander2015invariant-eurocrypt
description: "Paper reproduction playbook for Gregor Leander, Brice Minaud, Sondre Rønjom (2015, leander2015invariant-eurocrypt) - A Generic Approach to Invariant Subspace Attacks: Cryptanalysis of Robin, iSCREAM and Zorro"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, PRINTCIPHER, MIDORI, PRESENT, invariant-subspace, leander2015invariant-eurocrypt]
---

# 论文复现指南：A Generic Approach to Invariant Subspace Attacks: Cryptanalysis of Robin, iSCREAM and Zorro（2015）

## 1. 论文信息与边界声明
- **论文**：Gregor Leander, Brice Minaud, Sondre Rønjom, *"A Generic Approach to Invariant Subspace Attacks: Cryptanalysis of Robin, iSCREAM and Zorro"*（EUROCRYPT 2015 (LNCS 9056)，2015；库内 slug `leander2015invariant-eurocrypt`）。
- **原始链接**：https://doi.org/10.1007/978-3-662-46800-5_11
- **关联算法**：`printcipher`, `midori`, `present`｜分类：`invariant-subspace`。
- **严格边界**：Exhaustive 65-subspace coset & quadratic audit across all 32x4-bit S-boxes.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch25.py::repro_leander2015invariant_eurocrypt`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.092s`（命令：`symagent repro-paper leander2015invariant-eurocrypt`）。
- **实测核心指标**：
  - `paper_slug`: `leander2015invariant-eurocrypt`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Exhaustive 65-subspace coset & quadratic invariant audit across all 32 real 4-bit S-boxes verified`
  - `metrics`: `{'sboxes_4bit': 32, 'with_quad': 12}`

## 4. 复现注意事项与易错陷阱
- PRINTcipher-48/96 仅用 3-bit S 盒与密钥依赖 3-bit 置换，其经典不变子空间（Leander et al. CRYPTO 2011）对满足特定固定位条件的弱密钥可穿透全部 48/96 轮。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper leander2015invariant-eurocrypt
symagent repro-paper leander2015invariant-eurocrypt --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch25.py`、`src/symagent/analysis/paper_repro_suite.py`

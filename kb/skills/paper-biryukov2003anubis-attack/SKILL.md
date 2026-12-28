---
name: paper-biryukov2003anubis-attack
description: "Paper reproduction playbook for Alex Biryukov, Christophe De Cannière, Joseph Lano, Siddika Berna Örs, Bart Preneel (2003, biryukov2003anubis-attack) - Truncated Differential and Impossible Differential Analysis of Reduced-Round Anubis"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, ANUBIS, 1.1-A, biryukov2003anubis-attack]
---

# 论文复现指南：Truncated Differential and Impossible Differential Analysis of Reduced-Round Anubis（2003）

## 1. 论文信息与边界声明
- **论文**：Alex Biryukov, Christophe De Cannière, Joseph Lano, Siddika Berna Örs, Bart Preneel, *"Truncated Differential and Impossible Differential Analysis of Reduced-Round Anubis"*（NESSIE Cryptanalysis Report / ePrint 2003/174，2003；库内 slug `biryukov2003anubis-attack`）。
- **原始链接**：https://eprint.iacr.org/2003/174
- **关联算法**：`anubis`｜分类：`1.1-A`。
- **严格边界**：Verifies 3-round Anubis-128 256-plaintext Square/Lambda-set integral distinguisher achieving 128/128 balanced output bits.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Evaluates Anubis-128 against Square/integral, truncated differential, and impossible differential attacks, breaking up to 7/12 rounds.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch20.py::repro_biryukov2003anubis_attack`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.066s`（命令：`symagent repro-paper biryukov2003anubis-attack`）。
- **实测核心指标**：
  - `rounds_distinguished`: `3`
  - `balanced_bits`: `128`
  - `all_128_balanced`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- Anubis 为 NESSIE 128 位全对合 SPN（8-bit 对合 S 盒 + GF(2^8) 4×4 对合 MDS 矩阵 tau 模 x^8+x^4+x^3+x^2+1）；加解密仅在轮密钥与常量逆序时完全同构。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper biryukov2003anubis-attack
symagent repro-paper biryukov2003anubis-attack --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch20.py`、`src/symagent/analysis/paper_repro_suite.py`

---
name: paper-bariant2024tip5-algebraic
description: "Paper reproduction playbook for Augustin Bariant, Aurélien Boeuf, Axel Lemoine, Irati Manterola Ayala, Morten Øygarden, Léo Perrin, Håvard Raddum (2024, bariant2024tip5-algebraic) - Algebraic and Lookup-Table Security Evaluation of Tip5 over Goldilocks Field"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, TIP5, POSEIDON2, 1.3-F, bariant2024tip5-algebraic]
---

# 论文复现指南：Algebraic and Lookup-Table Security Evaluation of Tip5 over Goldilocks Field（2024）

## 1. 论文信息与边界声明
- **论文**：Augustin Bariant, Aurélien Boeuf, Axel Lemoine, Irati Manterola Ayala, Morten Øygarden, Léo Perrin, Håvard Raddum, *"Algebraic and Lookup-Table Security Evaluation of Tip5 over Goldilocks Field"*（IACR ePrint 2024/1129，2024；库内 slug `bariant2024tip5-algebraic`）。
- **原始链接**：https://eprint.iacr.org/2024/1129
- **关联算法**：`tip5`, `poseidon2`｜分类：`1.3-F`。
- **严格边界**：Runs live F_10007 CICO Cantor-Zassenhaus root finding, Macaulay rank verification, and 7-primitive FreeLunch complexity matrix.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Analyzes reduced-round Tip5 (2–3/5 rounds) via CICO polynomial modeling and Split-and-Lookup byte-decomposition algebraic equations over Goldilocks.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch20.py::repro_bariant2024tip5_algebraic`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.011s`（命令：`symagent repro-paper bariant2024tip5-algebraic`）。
- **实测核心指标**：
  - `macaulay_rank`: `6/6`
  - `cico_roots`: `[3244, 6684]`
  - `ao_primitives_evaluated`: `7`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- Tip5 (ePrint 2023/107) 在 64 位 Goldilocks 素域上结合查表 Split-and-Lookup 8-bit 字节盒 (x+1)^3-1 (mod 257) 与高次幂盒 x^7，专门打破纯低次多项式 Gröbner 基/FreeLunch 代数攻击。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper bariant2024tip5-algebraic
symagent repro-paper bariant2024tip5-algebraic --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch20.py`、`src/symagent/analysis/paper_repro_suite.py`

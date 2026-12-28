---
name: paper-szepieniec2023tip5
description: "Paper reproduction playbook for Alan Szepieniec, Alexander Lemmens, Jan Ferdinand Sauer, Bobbin Threadbare, Al-Kindi (2023, szepieniec2023tip5) - The Tip5 Hash Function: Recursive STARKs Go Wild"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, TIP5, 1.3-F, szepieniec2023tip5]
---

# 论文复现指南：The Tip5 Hash Function: Recursive STARKs Go Wild（2023）

## 1. 论文信息与边界声明
- **论文**：Alan Szepieniec, Alexander Lemmens, Jan Ferdinand Sauer, Bobbin Threadbare, Al-Kindi, *"The Tip5 Hash Function: Recursive STARKs Go Wild"*（IACR ePrint 2023/107，2023；库内 slug `szepieniec2023tip5`）。
- **原始链接**：https://eprint.iacr.org/2023/107
- **关联算法**：`tip5`｜分类：`1.3-F`。
- **严格边界**：Verifies Tip5 8-bit lookup S-box ((x+1)^3-1 mod 257) exact bijectivity and 320-bit Goldilocks sponge avalanche.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Introduces Tip5, a 5-round Goldilocks prime-field sponge hash for Triton VM STARKs combining 8-bit Split-and-Lookup S-boxes ((x+1)^3-1 mod 257) with x^7 power maps and a 16x16 circulant MDS.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch20.py::repro_szepieniec2023tip5`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.055s`（命令：`symagent repro-paper szepieniec2023tip5`）。
- **实测核心指标**：
  - `sbox8_bijective`: `True`
  - `sbox8_du`: `256`
  - `sbox8_nl`: `80`
  - `sbox8_deg`: `7`
  - `digest_bytes`: `40`
  - `avalanche_bits`: `167`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- Tip5 (ePrint 2023/107) 在 64 位 Goldilocks 素域上结合查表 Split-and-Lookup 8-bit 字节盒 (x+1)^3-1 (mod 257) 与高次幂盒 x^7，专门打破纯低次多项式 Gröbner 基/FreeLunch 代数攻击。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper szepieniec2023tip5
symagent repro-paper szepieniec2023tip5 --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch20.py`、`src/symagent/analysis/paper_repro_suite.py`

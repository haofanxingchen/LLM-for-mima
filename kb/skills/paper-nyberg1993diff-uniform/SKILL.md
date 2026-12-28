---
name: paper-nyberg1993diff-uniform
description: "Paper reproduction playbook for Kaisa Nyberg (1993, nyberg1993diff-uniform) - Differentially Uniform Mappings for Cryptography"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, SM4, ARIA, KHAZAD, KUZNYECHIK, sbox-foundations, nyberg1993diff-uniform]
---

# 论文复现指南：Differentially Uniform Mappings for Cryptography（1993）

## 1. 论文信息与边界声明
- **论文**：Kaisa Nyberg, *"Differentially Uniform Mappings for Cryptography"*（EUROCRYPT 1993 (LNCS 765, pp. 55-64)，1993；库内 slug `nyberg1993diff-uniform`）。
- **原始链接**：https://doi.org/10.1007/3-540-48285-7_6
- **关联算法**：`aes`, `sm4`, `aria`, `khazad`, `kuznyechik`｜分类：`sbox/foundations`。
- **严格边界**：Exact DDT + FWHT LAT + ANF degree audit of all 19 built-in 8-bit S-boxes confirming Nyberg optimal DU=4, NL=112, deg=7.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Establishes differential uniformity as a formal S-box security criterion and proves that multiplicative inversion x -> x^{-1} over GF(2^n) achieves optimal DU=4 (even n) and APN DU=2 (odd n).

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch18.py::repro_nyberg1993diff_uniform`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.997s`（命令：`symagent repro-paper nyberg1993diff-uniform`）。
- **实测核心指标**：
  - `audited_8bit_sboxes_count`: `19`
  - `aes_nyberg_optimal_du4_nl112_deg7`: `True`
  - `sm4_nyberg_optimal`: `True`
  - `aria_nyberg_optimal`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- KHAZAD 为 8 轮全对合 64 位 SPN（P/Q 复合 8-bit 对合 S 盒 + GF(2^8) 对合 8×8 MDS），其对合性使加解密仅在轮常量顺序上相反。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper nyberg1993diff-uniform
symagent repro-paper nyberg1993diff-uniform --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch18.py`、`src/symagent/analysis/paper_repro_suite.py`

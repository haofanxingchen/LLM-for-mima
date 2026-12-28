---
name: paper-guo2016keccak-preimage
description: "Paper reproduction playbook for Jian Guo, Meicheng Liu, Ling Song (2016, guo2016keccak-preimage) - Linear Structures: Applications to Cryptanalysis of Round-Reduced Keccak and SHAKE"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SHAKE256, SHA3, 1.3-D, guo2016keccak-preimage]
---

# 论文复现指南：Linear Structures: Applications to Cryptanalysis of Round-Reduced Keccak and SHAKE（2016）

## 1. 论文信息与边界声明
- **论文**：Jian Guo, Meicheng Liu, Ling Song, *"Linear Structures: Applications to Cryptanalysis of Round-Reduced Keccak and SHAKE"*（ASIACRYPT 2016 / LNCS 10031，2016；库内 slug `guo2016keccak-preimage`）。
- **原始链接**：https://doi.org/10.1007/978-3-662-53887-6_9
- **关联算法**：`shake256`, `sha3`｜分类：`1.3-D`。
- **严格边界**：Computes exact ANF algebraic degree 2 of Keccak chi row map (basis of linear-structure preimage attacks) and 24r SHAKE256 avalanche.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Introduces linear structures across the Keccak chi layer to linearize up to 3 rounds, yielding practical preimage attacks on 4-round SHAKE128 and SHA-3.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch21.py::repro_guo2016keccak_preimage`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.003s`（命令：`symagent repro-paper guo2016keccak-preimage`）。
- **实测核心指标**：
  - `keccak_chi_exact_anf_degree`: `2`
  - `shake256_24r_avalanche`: `141`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- SHAKE128/256 (FIPS 202) 域分隔字节为 0x1F（4-bit 后缀 1111 + pad10*1），不可与 SHA3-256 的 0x06 或原始 Keccak 的 0x01 混淆；短输出截断会等比例降低抗碰撞界。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper guo2016keccak-preimage
symagent repro-paper guo2016keccak-preimage --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch21.py`、`src/symagent/analysis/paper_repro_suite.py`

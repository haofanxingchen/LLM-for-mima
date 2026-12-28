---
name: paper-preneel1993hash-thesis
description: "Paper reproduction playbook for Bart Preneel (1993, preneel1993hash-thesis) - Analysis and Design of Cryptographic Hash Functions"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, MD4, MD5, monograph-hash-modes, preneel1993hash-thesis]
---

# 论文复现指南：Analysis and Design of Cryptographic Hash Functions（1993）

## 1. 论文信息与边界声明
- **论文**：Bart Preneel, *"Analysis and Design of Cryptographic Hash Functions"*（PhD Thesis, Katholieke Universiteit Leuven (COSIC)，1993；库内 slug `preneel1993hash-thesis`）。
- **原始链接**：https://homes.esat.kuleuven.be/~preneel/phd.html
- **关联算法**：`aes`, `md4`, `md5`｜分类：`monograph/hash-modes`。
- **严格边界**：Live constructive proof of Preneel's PGV Davies-Meyer fixed-point property h = D_m(0^128) => E_m(h)^h = h.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Foundational monograph classifying the 64 PGV block-cipher-based hash compression modes (including Davies-Meyer, Matyas-Meyer-Oseas, and Miyaguchi-Preneel) and formal hash security properties.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch18.py::repro_preneel1993hash_thesis`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper preneel1993hash-thesis`）。
- **实测核心指标**：
  - `davies_meyer_fixed_point_hex`: `7b1d29a16cf8ccab84f0b8a598e42fa6`
  - `dm_fixed_point_holds`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper preneel1993hash-thesis
symagent repro-paper preneel1993hash-thesis --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch18.py`、`src/symagent/analysis/paper_repro_suite.py`

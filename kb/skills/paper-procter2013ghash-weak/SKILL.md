---
name: paper-procter2013ghash-weak
description: "Paper reproduction playbook for Gordon Procter, Carlos Cid (2013, procter2013ghash-weak) - On Weak Keys and Forgery Attacks Against Polynomial-Based MAC Schemes"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, GHASH, POLY1305, 1.1-F, procter2013ghash-weak]
---

# 论文复现指南：On Weak Keys and Forgery Attacks Against Polynomial-Based MAC Schemes（2013）

## 1. 论文信息与边界声明
- **论文**：Gordon Procter, Carlos Cid, *"On Weak Keys and Forgery Attacks Against Polynomial-Based MAC Schemes"*（FSE 2013, LNCS 8424, pp. 287-304，2013；库内 slug `procter2013ghash-weak`）。
- **原始链接**：https://doi.org/10.1007/978-3-662-43933-3_15
- **关联算法**：`ghash`, `poly1305`｜分类：`1.1-F`。
- **严格边界**：Demonstrates GHASH weak-key collapse for H=0 (universal collision) and H=1 (pure XOR degeneracy).

## 2. 论文核心要点
- **核心摘要与技术贡献**：Analyzes algebraic weak-key classes in GF(2^128) GHASH and F_{2^130-5} Poly1305 where low-order multiplicative subgroups enable accelerated MAC forgery and multi-key targeting.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch19.py::repro_procter2013ghash_weak`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper procter2013ghash-weak`）。
- **实测核心指标**：
  - `h_zero_universal_collision`: `True`
  - `h_identity_degenerates_to_xor`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper procter2013ghash-weak
symagent repro-paper procter2013ghash-weak --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch19.py`、`src/symagent/analysis/paper_repro_suite.py`

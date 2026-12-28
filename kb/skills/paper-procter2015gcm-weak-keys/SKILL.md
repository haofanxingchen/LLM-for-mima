---
name: paper-procter2015gcm-weak-keys
description: "Paper reproduction playbook for Gordon Procter, Carlos Cid (2015, procter2015gcm-weak-keys) - Weak Keys in GCM and GMAC: Algebraic Subgroups and Polynomial Forgeries"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES-GMAC, AES-GCM, GHASH, 1.3-F, procter2015gcm-weak-keys]
---

# 论文复现指南：Weak Keys in GCM and GMAC: Algebraic Subgroups and Polynomial Forgeries（2015）

## 1. 论文信息与边界声明
- **论文**：Gordon Procter, Carlos Cid, *"Weak Keys in GCM and GMAC: Algebraic Subgroups and Polynomial Forgeries"*（FSE 2013 / Journal of Cryptology / ePrint 2013/144，2015；库内 slug `procter2015gcm-weak-keys`）。
- **原始链接**：https://eprint.iacr.org/2013/144
- **关联算法**：`aes-gmac`, `aes-gcm`, `ghash`｜分类：`1.3-F`。
- **严格边界**：Demonstrates GF(2^128) GHASH weak-key (H=0) universal collision collapse in GCM/GMAC.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Analyzes weak GHASH authentication subkeys lying in small subgroups of GF(2^128)* and quantifies polynomial forgery advantage in GCM and GMAC.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch21.py::repro_procter2015gcm_weak_keys`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper procter2015gcm-weak-keys`）。
- **实测核心指标**：
  - `h_zero_collision`: `True`
  - `ghash_hex`: `00000000000000000000000000000000`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- AES-GMAC (SP 800-38D / RFC 4543) 本质为明文为空的 AES-GCM，严格要求 Nonce 全局唯一（重用即遭 Joux 2006 GF(2^128) 多项式求根恢复 H 并任意伪造），且截短标签会显著放大弱子群风险。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper procter2015gcm-weak-keys
symagent repro-paper procter2015gcm-weak-keys --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch21.py`、`src/symagent/analysis/paper_repro_suite.py`

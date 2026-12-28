---
name: paper-albrecht2016-mimc
description: "Paper reproduction playbook for Martin R. Albrecht, Lorenzo Grassi, Christian Rechberger, Arnab Roy, Tyge Tiessen (2016, albrecht2016mimc) - MiMC: Efficient Encryption and Cryptographic Hashing with Minimal Multiplicative Complexity"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, MIMC, 1.3-design, albrecht2016mimc]
---

# 论文复现指南：MiMC: Efficient Encryption and Cryptographic Hashing with Minimal Multiplicative Complexity（2016）

## 1. 论文信息与边界声明
- **论文**：Martin R. Albrecht, Lorenzo Grassi, Christian Rechberger, Arnab Roy, Tyge Tiessen, *"MiMC: Efficient Encryption and Cryptographic Hashing with Minimal Multiplicative Complexity"*（ASIACRYPT 2016 (LNCS 10031, pp. 191-219)，2016；库内 slug `albrecht2016mimc`）。
- **原始链接**：https://eprint.iacr.org/2016/492
- **关联算法**：`mimc`｜分类：`1.3/design`。
- **严格边界**：严格边界：验证 MiMC-p/p-BN254（91 轮 x^7）与 MiMC-129/129（82 轮 x^3）精确有限域正逆双射实现。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Introduces the MiMC family of low-multiplicative-complexity block ciphers and hash functions (x -> (x + k + c_i)^3 or ^7) tailored for SNARKs, STARKs, and MPC.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch14.py::_repro_517_albrecht2016_mimc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`1.121s`（命令：`symagent repro-paper albrecht2016mimc`）。
- **实测核心指标**：
  - `mimc_bn254_bijection_ok`: `True`
  - `mimc_gf129_bijection_ok`: `True`
  - `bn254_rounds`: `91`
  - `gf129_rounds`: `82`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- MiMC 在二元域 GF(2^n) 下代数次数增长远慢于素域 F_p（Eichlseder et al. ASIACRYPT 2020）；不可把二元域全轮攻破直接外推为 BN254 等大素域 MiMC-p/p 破译。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper albrecht2016mimc
symagent repro-paper albrecht2016mimc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch14.py`、`src/symagent/analysis/paper_repro_suite.py`

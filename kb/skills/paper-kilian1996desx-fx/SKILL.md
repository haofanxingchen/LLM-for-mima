---
name: paper-kilian1996desx-fx
description: "Paper reproduction playbook for Joe Kilian, Phillip Rogaway (1996, kilian1996desx-fx) - How to Protect DES Against Exhaustive Key Search (Analysis of DESX / FX Construction)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, DESX, DES, 1.1-J, kilian1996desx-fx]
---

# 论文复现指南：How to Protect DES Against Exhaustive Key Search (Analysis of DESX / FX Construction)（1996）

## 1. 论文信息与边界声明
- **论文**：Joe Kilian, Phillip Rogaway, *"How to Protect DES Against Exhaustive Key Search (Analysis of DESX / FX Construction)"*（CRYPTO 1996 / LNCS 1109，1996；库内 slug `kilian1996desx-fx`）。
- **原始链接**：https://doi.org/10.1007/3-540-68697-5_20
- **关联算法**：`desx`, `des`｜分类：`1.1-J`。
- **严格边界**：Verifies DESX-184 FX key-whitening invertibility and exact zero-whitening equivalence to FIPS 46-3 DES.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Proves in the ideal-cipher model that key whitening K2 ^ E_K(P ^ K1) raises effective exhaustive-search security of DES from 2^56 to ~2^(k+n-log2(D)).

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch21.py::repro_kilian1996desx_fx`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper kilian1996desx-fx`）。
- **实测核心指标**：
  - `desx_roundtrip_ok`: `True`
  - `zero_whiten_equals_des`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- DESX (K2 ^ DES_K(P ^ K1)) 虽将经典穷举安全推高至 ~2^118，但存在显著相关密钥预白化抵消性质，且在量子 Q2 叠加态查询下可被 Leander-May (ASIACRYPT 2017) Grover-meets-Simon 以 O(2^28) 攻破。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper kilian1996desx-fx
symagent repro-paper kilian1996desx-fx --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch21.py`、`src/symagent/analysis/paper_repro_suite.py`

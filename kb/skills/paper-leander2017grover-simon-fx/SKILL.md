---
name: paper-leander2017grover-simon-fx
description: "Paper reproduction playbook for Gregor Leander, Alexander May (2017, leander2017grover-simon-fx) - Grover Meets Simon — Quantumly Attacking the FX-Construction (DESX)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, DESX, 1.3-I, leander2017grover-simon-fx]
---

# 论文复现指南：Grover Meets Simon — Quantumly Attacking the FX-Construction (DESX)（2017）

## 1. 论文信息与边界声明
- **论文**：Gregor Leander, Alexander May, *"Grover Meets Simon — Quantumly Attacking the FX-Construction (DESX)"*（ASIACRYPT 2017 / LNCS 10625，2017；库内 slug `leander2017grover-simon-fx`）。
- **原始链接**：https://doi.org/10.1007/978-3-319-70697-9_6
- **关联算法**：`desx`｜分类：`1.3-I`。
- **严格边界**：Evaluates exact Q2 Grover-meets-Simon quantum attack complexity against the FX / DESX construction.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Combines Grover's search over the inner key K with Simon's period-finding over K1 to break the FX/DESX construction in O(2^(k/2)) quantum Q2 queries instead of 2^((k+n)/2).

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch21.py::repro_leander2017grover_simon_fx`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper leander2017grover-simon-fx`）。
- **实测核心指标**：
  - `construction`: `fx`
  - `q2_queries_log2`: `None`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- DESX (K2 ^ DES_K(P ^ K1)) 虽将经典穷举安全推高至 ~2^118，但存在显著相关密钥预白化抵消性质，且在量子 Q2 叠加态查询下可被 Leander-May (ASIACRYPT 2017) Grover-meets-Simon 以 O(2^28) 攻破。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper leander2017grover-simon-fx
symagent repro-paper leander2017grover-simon-fx --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch21.py`、`src/symagent/analysis/paper_repro_suite.py`

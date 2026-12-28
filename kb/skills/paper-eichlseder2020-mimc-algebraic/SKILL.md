---
name: paper-eichlseder2020-mimc-algebraic
description: "Paper reproduction playbook for Maria Eichlseder, Lorenzo Grassi, Reinhard Lüftenegger, Morten Øygarden, Christian Rechberger, Markus Schofnegger, Qingju Wang (2020, eichlseder2020mimc-algebraic) - An Algebraic Attack on Ciphers with Low-Degree Round Functions: Application to Full MiMC"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, MIMC, 1.1-E, eichlseder2020mimc-algebraic]
---

# 论文复现指南：An Algebraic Attack on Ciphers with Low-Degree Round Functions: Application to Full MiMC（2020）

## 1. 论文信息与边界声明
- **论文**：Maria Eichlseder, Lorenzo Grassi, Reinhard Lüftenegger, Morten Øygarden, Christian Rechberger, Markus Schofnegger, Qingju Wang, *"An Algebraic Attack on Ciphers with Low-Degree Round Functions: Application to Full MiMC"*（ASIACRYPT 2020 (LNCS 12491, pp. 477-506)，2020；库内 slug `eichlseder2020mimc-algebraic`）。
- **原始链接**：https://eprint.iacr.org/2020/182
- **关联算法**：`mimc`｜分类：`1.1/E`。
- **严格边界**：严格边界：在缩尺二元域 GF(2^7) 上用快速 Möbius 变换精确测定 1–4 轮 MiMC 代数次数线性上界（r+1），不含全 82 轮 GF(2^129) 2^127 密钥恢复。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Proves tighter upper bounds on the algebraic degree growth of low-degree power maps over binary fields and mounts key-recovery attacks against full-round MiMC-n/n over F_{2^n}.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch14.py::_repro_518_eichlseder2020_mimc_algebraic`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.015s`（命令：`symagent repro-paper eichlseder2020mimc-algebraic`）。
- **实测核心指标**：
  - `gf2_7_mimc_exact_anf_degrees`: `{'r1': 2, 'r2': 2, 'r3': 4, 'r4': 4}`
  - `eichlseder_linear_degree_growth_verified`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- MiMC 在二元域 GF(2^n) 下代数次数增长远慢于素域 F_p（Eichlseder et al. ASIACRYPT 2020）；不可把二元域全轮攻破直接外推为 BN254 等大素域 MiMC-p/p 破译。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper eichlseder2020mimc-algebraic
symagent repro-paper eichlseder2020mimc-algebraic --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch14.py`、`src/symagent/analysis/paper_repro_suite.py`

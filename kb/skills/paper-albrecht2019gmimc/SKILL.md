---
name: paper-albrecht2019gmimc
description: "Paper reproduction playbook for Martin R. Albrecht, Lorenzo Grassi, Léo Perrin, Sebastian Ramacher, Christian Rechberger, Dragos Rotaru, Arnab Roy, Markus Schofnegger (2019, albrecht2019gmimc) - Feistel Structures for MPC, and More (GMiMC)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, GMIMC, zk-ao-feistel, albrecht2019gmimc]
---

# 论文复现指南：Feistel Structures for MPC, and More (GMiMC)（2019）

## 1. 论文信息与边界声明
- **论文**：Martin R. Albrecht, Lorenzo Grassi, Léo Perrin, Sebastian Ramacher, Christian Rechberger, Dragos Rotaru, Arnab Roy, Markus Schofnegger, *"Feistel Structures for MPC, and More (GMiMC)"*（ESORICS 2019 (LNCS 11736, pp. 151-171)，2019；库内 slug `albrecht2019gmimc`）。
- **原始链接**：https://eprint.iacr.org/2019/397
- **关联算法**：`gmimc`｜分类：`zk-ao/feistel`。
- **严格边界**：GMiMC-erf-t4 (Goldilocks F_p, d=7) 64-round invertible roundtrip, gcd(7, p-1)=1 bijection check, and 4-round full-branch diffusion.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Introduces the GMiMC family of generalized Feistel arithmetization-oriented permutations over F_p (GMiMC-erf, GMiMC-crf, GMiMC-nyb) minimizing multiplicative complexity in MPC and ZK circuits.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch17.py::repro_albrecht2019gmimc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper albrecht2019gmimc`）。
- **实测核心指标**：
  - `roundtrip_64r_ok`: `True`
  - `x7_goldilocks_bijection`: `True`
  - `changed_branches_after_4r`: `4`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- GMiMC-erf 在大素域 F_p 上采用扩展 Feistel 单 S 盒更新，其高阶差分与单变量代数度增长在分支数 t 较大时显着慢于全 SPN，需足额轮数防插值与零和攻击。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper albrecht2019gmimc
symagent repro-paper albrecht2019gmimc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch17.py`、`src/symagent/analysis/paper_repro_suite.py`

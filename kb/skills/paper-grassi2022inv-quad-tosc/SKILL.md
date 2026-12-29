---
name: paper-grassi2022inv-quad-tosc
description: "Paper reproduction playbook for Lorenzo Grassi, Silvia Onofri, Marco Pedicini, Luca Sozzi (2022, grassi2022inv-quad-tosc) - Invertible Quadratic Non-Linear Layers for MPC-/FHE-/ZK-Friendly Schemes over F_p^n: Application to Poseidon"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, POSEIDON, NEPTUNE, RESCUE-PRIME, zk-algebraic-design, grassi2022inv-quad-tosc]
---

# 论文复现指南：Invertible Quadratic Non-Linear Layers for MPC-/FHE-/ZK-Friendly Schemes over F_p^n: Application to Poseidon（2022）

## 1. 论文信息与边界声明
- **论文**：Lorenzo Grassi, Silvia Onofri, Marco Pedicini, Luca Sozzi, *"Invertible Quadratic Non-Linear Layers for MPC-/FHE-/ZK-Friendly Schemes over F_p^n: Application to Poseidon"*（IACR ToSC 2022(3)，2022；库内 slug `grassi2022inv-quad-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2022.i3.20-72
- **关联算法**：`poseidon`, `neptune`, `rescue-prime`｜分类：`zk-algebraic-design`。
- **严格边界**：在 Goldilocks 素域上验证可逆二次 Lai-Massey S 盒双射性并联动实测 Poseidon2 置换。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Constructs invertible quadratic S-boxes over prime fields F_p^n (Neptune / Poseidon variants) and evaluates their algebraic degree growth against interpolation and Gröbner-basis attacks.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch30.py::_repro_grassi2022inv_quad`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper grassi2022inv-quad-tosc`）。
- **实测核心指标**：
  - `verified`: `True`
  - `goldilocks_prime`: `0xffffffff00000001`
  - `quadratic_lai_massey_bijective_32trials`: `True`
  - `poseidon2_output_lane0`: `0xaecb900ab1e1a51`

## 4. 复现注意事项与易错陷阱
- Poseidon 在大素域 F_p 上采用 HADES 策略（外层全 S 盒轮 + 中层部分单 S 盒轮），代数/Gröbner 基与 CICO 攻击复杂度高度依赖部分轮数 R_P 与 S 盒幂次 alpha。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper grassi2022inv-quad-tosc
symagent repro-paper grassi2022inv-quad-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch30.py`、`src/symagent/analysis/paper_repro_suite.py`

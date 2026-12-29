---
name: paper-grassi2023bsq-tosc
description: "Paper reproduction playbook for Lorenzo Grassi (2023, grassi2023bsq-tosc) - Bounded Surjective Quadratic Functions over F_p^n for MPC-/ZK-/FHE-Friendly Symmetric Primitives"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, POSEIDON, NEPTUNE, RESCUE-PRIME, zk-algebraic-design, grassi2023bsq-tosc]
---

# 论文复现指南：Bounded Surjective Quadratic Functions over F_p^n for MPC-/ZK-/FHE-Friendly Symmetric Primitives（2023）

## 1. 论文信息与边界声明
- **论文**：Lorenzo Grassi, *"Bounded Surjective Quadratic Functions over F_p^n for MPC-/ZK-/FHE-Friendly Symmetric Primitives"*（IACR ToSC 2023(2)，2023；库内 slug `grassi2023bsq-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2023.i2.94-131
- **关联算法**：`poseidon`, `neptune`, `rescue-prime`｜分类：`zk-algebraic-design`。
- **严格边界**：在 F_257^2 上穷举验证双剪切二次映射的严格满射双射性（66,049/66,049）。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Classifies bounded-degree surjective quadratic layers over large prime fields F_p^n for low-multiplicative-depth ZK/MPC/FHE hash permutations and derives algebraic resistance criteria.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch31.py::_repro_grassi2023bsq`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.026s`（命令：`symagent repro-paper grassi2023bsq-tosc`）。
- **实测核心指标**：
  - `verified`: `True`
  - `field_prime`: `257`
  - `quadratic_shear_surjective_size`: `66049`

## 4. 复现注意事项与易错陷阱
- Poseidon 在大素域 F_p 上采用 HADES 策略（外层全 S 盒轮 + 中层部分单 S 盒轮），代数/Gröbner 基与 CICO 攻击复杂度高度依赖部分轮数 R_P 与 S 盒幂次 alpha。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper grassi2023bsq-tosc
symagent repro-paper grassi2023bsq-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch31.py`、`src/symagent/analysis/paper_repro_suite.py`

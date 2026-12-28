---
name: paper-hadipour2026-divisibility-distinguishers
description: "Paper reproduction playbook for Hosein Hadipour (2026, eprint-2026-2471) - Connecting Cryptanalytic Distinguishers through Divisibility"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, PRESENT, 1.1-F, eprint-2026-2471]
---

# 论文复现指南：Connecting Cryptanalytic Distinguishers through Divisibility（2026）

## 1. 论文信息与边界声明
- **论文**：Hosein Hadipour, *"Connecting Cryptanalytic Distinguishers through Divisibility"*（ePrint 2026/2471，2026；分类 `1.1-F`；库内 slug `eprint-2026-2471`）。
- **原始链接**：https://eprint.iacr.org/2026/2471
- **研究领域与目标原语**：代数攻击、立方攻击与流密码分析（Algebraic / XL / Cube / Superpoly / Correlation）｜关联算法：`present`。
- **严格边界**：在 PRESENT S 盒（位权恒被 8 整除）与 2 轮 PRESENT（全 64 位偶权且 ≥32 位被 4 整除）上实证高阶 2-adic 可整除性区分性质。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `代数攻击、立方攻击与流密码分析（Algebraic / XL / Cube / Superpoly / Correlation）`，针对 `present` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：Integral distinguishers can reveal more than a zero-sum property: the number of ones in an output component may be divisible by a high power of $2$, rather than merely being even. To exploit this divisibility, we relate linear, integral, differential-linear, and restricted differential sums through two-way conversions with explicit divisibility guarantees and data complexity, recovering established links as special cases. We derive exact random-permutation probabilities and rigorous bounds...
- **知识库审校注记**：由 SymAgent 自动更新生成；更新时间 2026-11-15，已分类，仍需核验原文。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch9.py::_repro_352_hadipour2026_divisibility`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper eprint-2026-2471`）。
- **实测核心指标**：
  - `present_sbox_bit_weights_div_8`: `True`
  - `present_2r_all_64_bits_even`: `True`
  - `present_2r_bits_divisible_by_4`: `64`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **超多项式退化与缩放参数边界**：立方攻击中 BLR 线性检验须配合多组独立随机密钥验真以防常量 0 退化；代数（XL/Gröbner/CICO）与快速相关攻击在缩减规模上验证原理，外推至全尺寸须计入矩阵秩与内存指数爆炸。
- **PRESENT 位序与 P 层对齐**：S 盒输出经 64-bit 比特置换 `P(i)=(16*i)%63`（`P(63)=63`）打散至跨半字节位置，积分/线性/差分掩码必须与 `ciphers/present.py` 的位编号严格一致。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper eprint-2026-2471
symagent repro-paper eprint-2026-2471 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch9.py`、`src/symagent/analysis/paper_repro_suite.py`

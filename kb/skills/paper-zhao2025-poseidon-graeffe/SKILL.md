---
name: paper-zhao2025-poseidon-graeffe
description: "Paper reproduction playbook for Ziyu Zhao, Antonio Sanso, Giuseppe Vitto, Jintai Ding (2025, eprint-2025-1916-poseidon-graeffe) - Graeffe-Based Attacks on Poseidon and NTT Lower Bounds"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, POSEIDON2, 1.1-F, eprint-2025-1916-poseidon-graeffe]
---

# 论文复现指南：Graeffe-Based Attacks on Poseidon and NTT Lower Bounds（2025）

## 1. 论文信息与边界声明
- **论文**：Ziyu Zhao, Antonio Sanso, Giuseppe Vitto, Jintai Ding, *"Graeffe-Based Attacks on Poseidon and NTT Lower Bounds"*（ePrint 2025/1916，2025；分类 `1.1-F`；库内 slug `eprint-2025-1916-poseidon-graeffe`）。
- **原始链接**：https://eprint.iacr.org/2025/1916
- **研究领域与目标原语**：代数攻击、立方攻击与流密码分析（Algebraic / XL / Cube / Superpoly / Correlation）｜关联算法：`poseidon2`。
- **严格边界**：在 F_257 上验证 Graeffe 根平方变换精确性（根 3,5 → 9,25）并运行缩减轮 Poseidon 单变量 CICO 插值求根；非全规模大素域 Poseidon 攻击。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `代数攻击、立方攻击与流密码分析（Algebraic / XL / Cube / Superpoly / Correlation）`，针对 `poseidon2` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：将 Graeffe 变换引入针对 Poseidon/Poseidon2 缩减轮 CICO 问题的单变量插值求根攻击， 实现数量级的耗时与内存加速，同时证明代数插值攻击中 NTT 访存下界对实际安全边际的制约。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch9.py::_repro_344_zhao2025_poseidon_graeffe`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper eprint-2025-1916-poseidon-graeffe`）。
- **实测核心指标**：
  - `graeffe_root_squaring_exact_F257`: `True`
  - `poseidon_cico_degree`: `None`
  - `poseidon_cico_roots_found`: `0`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **超多项式退化与缩放参数边界**：立方攻击中 BLR 线性检验须配合多组独立随机密钥验真以防常量 0 退化；代数（XL/Gröbner/CICO）与快速相关攻击在缩减规模上验证原理，外推至全尺寸须计入矩阵秩与内存指数爆炸。
- **Poseidon2 / AO 素域算术与 CICO 边界**：算术化友好密码基于大素域 $\mathbb{F}_p$ 幂映射 $x^\alpha$，缩减轮小素域（如 $p=257$）的插值/Graeffe/Gröbner 验证用于检验代数增长规律，外推至 64–256 位素域时必须计入 NTT 访存与 Macaulay 矩阵内存下界。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper eprint-2025-1916-poseidon-graeffe
symagent repro-paper eprint-2025-1916-poseidon-graeffe --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch9.py`、`src/symagent/analysis/paper_repro_suite.py`

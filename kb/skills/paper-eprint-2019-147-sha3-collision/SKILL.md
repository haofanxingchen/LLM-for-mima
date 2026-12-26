---
name: paper-eprint-2019-147-sha3-collision
description: "Paper reproduction playbook for Practical Collision Attacks against Round-Reduced SHA-3 (2019, eprint-2019-147): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, SHA-3, Keccak, CP-kernel, collision, sponge, eprint-2019-147]
---

# 论文复现指南：SHA-3 / Keccak 实用碰撞原理：χ5 二次性、CP-Kernel 零扩散与截断碰撞实证（2019）

## 1. 论文信息与边界声明
- **论文**：Jian Guo, Guohong Liao, Guozhen Liu, Meicheng Liu, Kexin Qiao, Ling Song, *"Practical Collision Attacks against Round-Reduced SHA-3"*（ePrint 2019/147, 2019；分类 `1.1-H`；库内 slug `eprint-2019-147`）。
- **原始链接**：https://eprint.iacr.org/2019/147
- **严格边界**：核验 Keccak-f[1600] 5-bit χ S 盒二次性质、CP-kernel 双比特偶校验差分穿越 θ/ρ/π 零扩散（HW 保持 2 vs 单比特扩散至 11），并现场找到真实 SHA3-256 16-bit 截断碰撞对；不含 5–6 轮完整自由起始碰撞。

## 2. 核心方法与建模要点
- **Keccak CP-Kernel 碰撞核心**：Keccak-f[1600] 线性层由列奇偶混合 $\theta$ 与位旋转重排 $\rho, \pi$ 组成。任意 1 比特差分经 $\theta$ 会立即扩散为 **11 比特**；但若在同一 $(x, z)$ 列内放置偶数个差分比特（Column-Parity Kernel，简称 CP-kernel），$\theta$ 效应严格抵消，穿越整层 $\theta\circ\rho\circ\pi$ 后汉明重量仍严格保持 **2 比特**！结合 5-bit $\chi$ 映射仅为二次函数（`deg=2`），即可构造高效碰撞路径。
- **复现验证**：核验 Keccak $\chi_5$ S 盒（`DU=8, NL=8.0, deg=2`），直接调用 `sha3_trail.linear` 实测 CP-kernel 双比特输入输出重量 `2 -> 2`（对照单比特 `1 -> 11`），并现场找到真实 SHA3-256 16-bit 截断碰撞对（40 次评估，摘要 `0xf135`）。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`0.022s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper eprint-2019-147`
- **keccak_chi5_du**：`8`
- **keccak_chi5_nl**：`8.0`
- **keccak_chi5_algebraic_degree**：`2`
- **cp_kernel_2bit_after_linear_hw**：`2`
- **non_kernel_1bit_after_linear_hw**：`11`
- **sha3_16bit_collision_evals**：`40`
- **sha3_16bit_collision_digest**：`0xf135`
- **sha3_16bit_collision_verified**：`True`

## 4. 易错陷阱与方法边界
- CP-kernel 条件在经过一轮 $\chi$ 后会被非线性打破，因此多轮碰撞攻击需要借助目标差分连接器（target difference connector）利用消息自由度保持后续列偶校验。
- 本轮同时修复了 `sha3_trail.py` 中缺失 `verify_trail` 的历史缺陷。

## 5. 复现入口与关联文件
- Agent 工具：`run_advanced_primitive`、`reproduce_paper`
- 命令行：`symagent repro-paper eprint-2019-147 --json`
- [sha3_trail.py](file:///d:/毕设相关/symagent/src/symagent/analysis/sha3_trail.py)
- [nextgen_primitives.py](file:///d:/毕设相关/symagent/src/symagent/analysis/nextgen_primitives.py)

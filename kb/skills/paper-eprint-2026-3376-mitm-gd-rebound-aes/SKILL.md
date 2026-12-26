---
name: paper-eprint-2026-3376-mitm-gd-rebound-aes
description: "Paper reproduction playbook for Meet-in-the-Middle Meets Guess-and-Determine Rebound: Applications to AES (2026, eprint-2026-3376-mitm-gd-rebound-aes): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, rebound, MITM, guess-and-determine, AES, Super-Sbox, LED, MIDORI, SKINNY, PRINCE, eprint-2026-3376-mitm-gd-rebound-aes]
---

# 论文复现指南：MITM 与 Guess-and-Determine Rebound 融合攻击：AES Super-Sbox 入站与密钥桥接（2026）

## 1. 论文信息与边界声明
- **论文**：Qingliang Hou, Liyuan Tang, Xiaoyang Dong, *"Meet-in-the-Middle Meets Guess-and-Determine Rebound: Applications to AES"*（ePrint 2026/3376, 2026；分类 `1.2-I`；库内 slug `eprint-2026-3376-mitm-gd-rebound-aes`）。
- **原始链接**：https://eprint.iacr.org/2026/3376
- **严格边界**：联合运行 LED/MIDORI/SKINNY/PRINCE 4 种 4-nibble 列 2 轮 Super-Sbox Rebound 入站求解、AES 密钥字桥接 Autoguess 最小基与 16-bit MITM 原像加速；非完整 128-bit AES 字节级 MITM-GD-Rebound 碰撞。

## 2. 核心方法与建模要点
- **三元融合框架（MITM + GD + Super-Sbox Rebound）**：论文将中间相遇（Meet-in-the-Middle）与活跃 S 盒线性化嵌入猜测-确定回弹（Guess-and-Determine Rebound）的入站阶段，克服高轮非线性环回溯瓶颈，优化缩减轮 AES-128 与全轮 AES-256 的选择密钥区分器复杂度。
- **平台三模块联合复现**：
  1. **Super-Sbox 入站求解**：调用 `advanced_primitives.solve_super_sbox_inbound` 在 **LED**（$2^{21}$ DoF, `fixed0=32`）、**MIDORI**（$2^{24}$ DoF, `fixed0=0`）、**SKINNY**（$2^{25}$ DoF, `fixed0=2048`）与 **PRINCE**（$2^{24}$ DoF, `fixed0=256`）全部 4 种 4-nibble SPN 列上完成求解并逐对前向验算。
  2. **Guess-and-Determine 密钥桥接**：调用 `autoguess.solve_guess_and_determine` 对 AES 密钥字递推关系 `ks1..ks3` 求解最小猜测集，从已知 `{w0, w4}` 仅需 **2 个最小猜测基**即可决定全部目标字 `{w1, w2, w3, w5, w6}`。
  3. **MITM 双向独立匹配加速**：调用 `nextgen_primitives.mitm_preimage_md(chunk_bits=10, seed=42)` 在 16-bit 缩减压缩函数上验证 MITM 相对穷举实现 **110.33×** 实测加速比。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`1.861s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper eprint-2026-3376-mitm-gd-rebound-aes`
- **super_sbox_4_ciphers**：`led={'paths': 1, 'dof_log2': 21.0, 'fixed0': 32}`, `midori={'paths': 2, 'dof_log2': 24.0, 'fixed0': 0}`, `skinny={'paths': 2, 'dof_log2': 25.0, 'fixed0': 2048}`, `prince={'paths': 1, 'dof_log2': 24.0, 'fixed0': 256}`
- **aes_keybridge_min_guesses**：`2`
- **mitm_16bit_speedup**：`110.33`

## 4. 易错陷阱与方法边界
- 自由中轮密钥 DoF 表示在任意可选 $K_{\text{mid}}$ 下的解空间；当 $K_{\text{mid}}$ 固定（如 $K=0$）时具体解数可能为 0（如本例 MIDORI `fixed0=0`），在将 GD 与 Rebound 拼接时必须严格区分自由密钥入站与固定密钥入站。
- 扩展至 128-bit 字节级 AES Super-Sbox 联合 MITM-GD 需利用 SAT/CP 约束自动调度前/后向自由字节（neutral bytes）以避免内存爆炸。

## 5. 复现入口与关联文件
- Agent 工具：`run_advanced_primitive`、`reproduce_paper`、`run_autoguess`
- 命令行：`symagent repro-paper eprint-2026-3376-mitm-gd-rebound-aes --json`
- [advanced_primitives.py](file:///d:/毕设相关/symagent/src/symagent/analysis/advanced_primitives.py)
- [nextgen_primitives.py](file:///d:/毕设相关/symagent/src/symagent/analysis/nextgen_primitives.py)
- [autoguess.py](file:///d:/毕设相关/symagent/src/symagent/analysis/autoguess.py)

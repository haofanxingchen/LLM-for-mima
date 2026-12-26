---
name: paper-eprint-2025-1670-chacha-mixderive
description: "Paper reproduction playbook for Mixderive: A New Framework of Deriving Linear Approximations and Improved Differential-Linear Distinguishers for ChaCha (2025, eprint-2025-1670): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, ChaCha20, Mixderive, differential-linear, multi-bit-mask, ARX, eprint-2025-1670]
---

# 论文复现指南：Mixderive — ChaCha20 多比特线性掩码差分-线性发现与 Held-Out 复核（2025）

## 1. 论文信息与边界声明
- **论文**：Zhengting Li, Lin Ding, Xinhai Wang, Jiang Wan, *"Mixderive: A New Framework of Deriving Linear Approximations and Improved Differential-Linear Distinguishers for ChaCha"*（ePrint 2025/1670, 2025；分类 `1.1-C`；库内 slug `eprint-2025-1670`）。
- **原始链接**：https://eprint.iacr.org/2025/1670
- **严格边界**：在 2 轮 ChaCha20 上自动搜索双比特异或线性掩码并经独立 held-out 种子（2048 样本）统计复核；不含 7 轮高维多比特线性逼近。

## 2. 核心方法与建模要点
- **核心思路**：单比特输出掩码往往受限于 ARX 进位扩散；组合跨字同位双比特异或掩码 $w_a[b] \oplus w_b[b]$ 可在 ARX 异或-循环移位结构中抵消部分中间随机化项，获得更高差分-线性相关性。
- **防偏差复现**：在 2 轮 ChaCha20 上用发现种子（`seed=42`, 1024 对）扫描跨字双比特掩码，自动定位 `w3[2] ^ w11[2]`（`corr=0.9395`），再在独立 held-out 种子（`seed=2025`, 2048 对）上复核确认 **`corr=0.9434`（$z = 42.69$）**。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`0.174s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper eprint-2025-1670`
- **rounds**：`2`
- **best_two_bit_mask**：`w3[2] ^ w11[2]`
- **discovery_corr**：`0.9395`
- **heldout_corr**：`0.9434`
- **heldout_z_score**：`42.69`

## 4. 易错陷阱与方法边界
- 多比特掩码搜索空间随组合比特数呈指数增长，不设独立 held-out 复验极易被多重检验假峰值误导。
- 双比特异或掩码在加轮后可能因进位传播迅速衰减，须逐轮重新评估最优掩码。

## 5. 复现入口与关联文件
- Agent 工具：`reproduce_paper`
- 命令行：`symagent repro-paper eprint-2025-1670 --json`
- [paper_repro_batch2.py](file:///d:/毕设相关/symagent/src/symagent/analysis/paper_repro_batch2.py)

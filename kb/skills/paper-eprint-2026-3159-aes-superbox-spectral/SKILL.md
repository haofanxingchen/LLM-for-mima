---
name: paper-eprint-2026-3159-aes-superbox-spectral
description: "Paper reproduction playbook for Spectral uniformity of the AES superbox (2026, eprint-2026-3159-aes-superbox-spectral): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, AES, Super-Sbox, spectral-uniformity, MDS, LED, DDT, eprint-2026-3159-aes-superbox-spectral]
---

# 论文复现指南：AES Superbox 谱均匀性与 16-bit MDS Super-Sbox 全域差分分布实测（2026）

## 1. 论文信息与边界声明
- **论文**：Tim Beyne, Nathaniel Hurst, *"Spectral uniformity of the AES superbox"*（IACR ePrint 2026/3159, 2026；分类 `1.2-I`；库内 slug `eprint-2026-3159-aes-superbox-spectral`）。
- **原始链接**：https://eprint.iacr.org/2026/3159
- **严格边界**：证明 AES 4r 最小活跃字节数 25，并穷举 2^16 构造完整 LED 16-bit MDS Super-Sbox 置换表实测其精确行 DDT 峰值与输出分布均匀性；规模缩减为 16-bit MDS Superbox。

## 2. 核心方法与建模要点
- **谱均匀性视角**：AES Superbox（2 轮 `SB -> MC -> SB`）的差分分布矩阵（DDT）奇异值与行最大项刻画了 2 轮局部混合后的均匀性，直接决定宽轨迹多轮聚类上界。
- **缩减 MDS 全表实测**：(1) 用 `aes_active.search(4)` 复核 AES 4 轮精确宽轨迹下界 **25**；(2) 在 $2^{16}=65536$ 全定义域上完整构造 LED 16-bit MDS Super-Sbox 置换表，验证严格双射性，并对 4 个单 nibble 输入差分（`0x1, 0x10, 0x100, 0x1000`）精确测得行最大 DDT 项均为 **`64`**（覆盖 `4940–6572` 种不同输出差分）。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`1.109s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper eprint-2026-3159-aes-superbox-spectral`
- **aes_4r_min_active_bytes**：`25`
- **led_16bit_supersbox_bijection**：`True`
- **led_supersbox_ddt_rows**：`0x1={'max_ddt_entry': 64, 'distinct_outputs': 6132}`, `0x10={'max_ddt_entry': 64, 'distinct_outputs': 4940}`, `0x100={'max_ddt_entry': 64, 'distinct_outputs': 6572}`, `0x1000={'max_ddt_entry': 64, 'distinct_outputs': 5572}`

## 4. 易错陷阱与方法边界
- 固定密钥 Super-Sbox 的行 DDT 分布随中轮密钥 $K_{\text{mid}}$ 变化，全均匀性评估需考虑密钥平均谱与最坏密钥谱。
- 16-bit MDS Super-Sbox 可穷举精确测量，而 32-bit AES Superbox 需借助解析奇异值界（论文核心方法）。

## 5. 复现入口与关联文件
- Agent 工具：`run_advanced_primitive`、`reproduce_paper`
- 命令行：`symagent repro-paper eprint-2026-3159-aes-superbox-spectral --json`
- [aes_active.py](file:///d:/毕设相关/symagent/src/symagent/analysis/aes_active.py)
- [advanced_primitives.py](file:///d:/毕设相关/symagent/src/symagent/analysis/advanced_primitives.py)

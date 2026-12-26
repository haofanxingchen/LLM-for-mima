---
name: paper-eprint-2026-1837-chacha-puncturing
description: "Paper reproduction playbook for Enhanced Differential-Linear Cryptanalysis of ChaCha Based on Bit Puncturing (2026, eprint-2026-1837): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, ChaCha20, PNB, bit-puncturing, differential-linear, ARX, eprint-2026-1837]
---

# 论文复现指南：基于比特穿孔（Bit Puncturing）的 ChaCha 差分-线性与 PNB 谱分析（2026）

## 1. 论文信息与边界声明
- **论文**：Xinhai Wang, Lin Ding, Zhengting Li, Honglei Wang, Jiang Wan, Bin Hu, *"Enhanced Differential-Linear Cryptanalysis of ChaCha Based on Bit Puncturing"*（ePrint 2026/1837, 2026；分类 `1.1-C`；库内 slug `eprint-2026-1837`）。
- **原始链接**：https://eprint.iacr.org/2026/1837
- **严格边界**：在 2 轮 ChaCha20 上实测单比特密钥穿孔（Bit Puncturing）下的 PNB 中性概率谱；不含 7 轮多比特组合穿孔优化。

## 2. 核心方法与建模要点
- **核心思想**：在 ChaCha 的 PNB（Probabilistic Neutral Bits）与比特穿孔增强攻击中，对单个密钥比特施加翻转（穿孔）并测量区分器输出奇偶校验保持不变的概率 $\gamma_i = \Pr[\Gamma(K) = \Gamma(K \oplus e_i)]$。高 $\gamma_i$ 比特可推迟猜测或穿孔忽略，从而压低在线搜索空间。
- **复现实验**：在 2 轮 ChaCha20 区分器（`base_dl_corr = 0.9395`, 1024 独立随机样本）上逐一穿孔 8 个密钥字的 LSB，精确测量每个密钥比特的中性概率谱。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`0.267s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper eprint-2026-1837`
- **rounds**：`2`
- **samples**：`1024`
- **base_dl_corr**：`0.9395`
- **key_word_neutrality**：`k0_bit0=0.9385`, `k1_bit0=0.9746`, `k2_bit0=0.9795`, `k3_bit0=1.0`, `k4_bit0=1.0`, `k5_bit0=0.9883`, `k6_bit0=1.0`, `k7_bit0=1.0`
- **high_neutrality_bits_ge_075**：`8`

## 4. 易错陷阱与方法边界
- 单比特中性度高并不自动意味着多比特同时穿孔仍保持独立中性，组合穿孔必须联合重测相关性。
- 不同轮数与输入差分位置下 PNB 集合完全不同，不可直接跨配置复用。

## 5. 复现入口与关联文件
- Agent 工具：`reproduce_paper`
- 命令行：`symagent repro-paper eprint-2026-1837 --json`
- [paper_repro_suite.py](file:///d:/毕设相关/symagent/src/symagent/analysis/paper_repro_suite.py)

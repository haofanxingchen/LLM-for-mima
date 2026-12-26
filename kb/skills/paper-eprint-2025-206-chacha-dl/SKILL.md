---
name: paper-eprint-2025-206-chacha-dl
description: "Paper reproduction playbook for Revisiting the Differential-Linear Attacks on ChaCha from IEEE TIT and INDOCRYPT 2024 (Extended Abstract) (2025, eprint-2025-206): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, ChaCha20, differential-linear, ARX, held-out, stream-cipher, eprint-2025-206]
---

# 论文复现指南：ChaCha20 差分-线性攻击复核与 Held-Out 相关性验证（2025）

## 1. 论文信息与边界声明
- **论文**：Xinhai Wang, Lin Ding, Zhengting Li, Jiang Wan, Bin Hu, *"Revisiting the Differential-Linear Attacks on ChaCha from IEEE TIT and INDOCRYPT 2024 (Extended Abstract)"*（ePrint 2025/206, 2025；分类 `1.1-C`；库内 slug `eprint-2025-206`）。
- **原始链接**：https://eprint.iacr.org/2025/206
- **严格边界**：验证纯 Python ChaCha20 20 轮与 PyCryptodome 对齐、QR 差分轨迹及 3 轮经验 DL 相关性；不含 7 轮完整 ChaCha 攻击。

## 2. 核心方法与建模要点
- **核心问题**：ARX 流密码 ChaCha 的多轮差分-线性区分器常因高维输出搜索（512 bit）产生多重检验偏差（look-elsewhere bias），文献间相关性估值需要严格独立复核。
- **两阶段防偏差协议**：(1) 先将纯 Python 20 轮 ChaCha20 与 PyCryptodome 参考实现逐字节比对对齐；(2) 用 `stream_qr.search('chacha20')` 验证单 QR 差分轨迹；(3) 在 3 轮 ChaCha20 上对 Nonce 第 13 字第 6 比特注入差分，用探索种子（`seed=42`, 2048 样本）全扫 512 输出比特找到峰值 `(word=3, bit=29)`，再切换**全新独立种子**（`seed=1337`, 4096 样本）做 held-out 确认，消除多重检验假阳性。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`0.384s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper eprint-2025-206`
- **chacha20_20r_pycryptodome_aligned**：`True`
- **qr_trail_log2**：`-4.0`
- **qr_trail_verified**：`True`
- **chacha_3r_dl_best_word**：`3`
- **chacha_3r_dl_best_bit**：`29`
- **chacha_3r_dl_discovery_corr**：`0.1172`
- **chacha_3r_dl_heldout_corr**：`0.1108`
- **chacha_3r_dl_heldout_z_score**：`7.09`

## 4. 易错陷阱与方法边界
- 在全部 512 输出比特中取最大经验相关性而不做独立样本复验，在 $N=2048$ 时随机噪声即可达到 $z \approx 3.5$。
- 务必核实 ChaCha 矩阵常量、小端序字布局与末轮 feed-forward 模加是否与标准 RFC 8439 一致。

## 5. 复现入口与关联文件
- Agent 工具：`reproduce_paper`
- 命令行：`symagent repro-paper eprint-2025-206 --json`
- [stream_qr.py](file:///d:/毕设相关/symagent/src/symagent/analysis/stream_qr.py)
- [paper_repro_suite.py](file:///d:/毕设相关/symagent/src/symagent/analysis/paper_repro_suite.py)

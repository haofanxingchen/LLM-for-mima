---
name: paper-eprint-2025-1830-chacha-salsa-pnb
description: "Paper reproduction playbook for A New Approach to Improved PNB-based Attacks on Reduced-round ChaCha and Salsa (2025, eprint-2025-1830): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, Salsa20, ChaCha20, PNB, ARX, stream-cipher, eprint-2025-1830]
---

# 论文复现指南：ChaCha 与 Salsa 缩减轮 PNB 密钥恢复与 QR 轨迹对比（2025）

## 1. 论文信息与边界声明
- **论文**：Goutam Paul, Anup Kumar Kundu, Sucheta Chakrabarti, *"A New Approach to Improved PNB-based Attacks on Reduced-round ChaCha and Salsa"*（ePrint 2025/1830, 2025；分类 `1.1-F`；库内 slug `eprint-2025-1830`）。
- **原始链接**：https://eprint.iacr.org/2025/1830
- **严格边界**：验证 Salsa20 20 轮 PyCryptodome 对齐、Salsa20/ChaCha20 QR 差分轨迹与 2 轮 Salsa20 PNB 中性密钥字筛选；不含 8 轮完整 PNB 密钥恢复。

## 2. 核心方法与建模要点
- **核心框架**：Salsa20 与 ChaCha20 共享 4×4 32-bit ARX 状态矩阵，PNB 攻击先找前段高偏差分-线性区分器，再统计后段逆向计算中对目标比特奇偶影响极小的概率中性密钥比特（PNB），只对显著密钥比特穷举。
- **复现内容**：验证纯 Python 20 轮 Salsa20 与 PyCryptodome 逐字节一致；调用 `stream_qr.search` 同步求取并验证 Salsa20（`-3.0`）与 ChaCha20（`-4.0`）QR 差分轨迹；在 2 轮 Salsa20 上实测 8 个密钥字全部满足 $\ge 0.75$ 高中性度。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`0.346s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper eprint-2025-1830`
- **salsa20_20r_pycryptodome_aligned**：`True`
- **salsa20_qr_log2**：`-3.0`
- **chacha20_qr_log2**：`-4.0`
- **salsa20_2r_neutral_key_words**：`8`

## 4. 易错陷阱与方法边界
- Salsa20 的矩阵布局（对角常量、密钥分列两段）与 ChaCha20（顶行常量、连续密钥行）不同，逆向轮函数索引极易写混。
- PNB 复杂度取决于非中性比特数 $m$ 与后向逼近相关度 $\epsilon_a$，总时间需计入 $2^m \cdot N$。

## 5. 复现入口与关联文件
- Agent 工具：`reproduce_paper`
- 命令行：`symagent repro-paper eprint-2025-1830 --json`
- [stream_qr.py](file:///d:/毕设相关/symagent/src/symagent/analysis/stream_qr.py)
- [paper_repro_suite.py](file:///d:/毕设相关/symagent/src/symagent/analysis/paper_repro_suite.py)

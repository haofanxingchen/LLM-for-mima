---
name: paper-2025-des-ml-linear
description: "Paper reproduction playbook for Improved Machine Learning-Aided Linear Cryptanalysis: Application to DES (2025, curated-2025-des-ml-linear): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, DES, linear, LAT, Matsui, S-box, ML-linear, curated-2025-des-ml-linear]
---

# 论文复现指南：DES 线性/机器学习分析：8 个 S 盒精确 LAT 峰值与 Matsui S5 偏差复现（2025）

## 1. 论文信息与边界声明
- **论文**：see DOI, *"Improved Machine Learning-Aided Linear Cryptanalysis: Application to DES"*（Cybersecurity, 2025；分类 `1.1-A`；库内 slug `curated-2025-des-ml-linear`）。
- **原始链接**：https://doi.org/10.1186/s42400-024-00327-4
- **严格边界**：穷举验证 DES 8 个 6×4 S 盒的精确 LAT 峰值（复现 S5 经典的 Matsui -20/64 偏差）、4 轮差分轨迹与雪崩均值；不含 16 轮神经网络辅助线性密钥恢复。

## 2. 核心方法与建模要点
- **核心根基**：DES 线性密码分析（Matsui, EUROCRYPT 1993）及现代 ML 辅助线性改进均根植于 DES 8 个 6×4 S 盒的线性逼近表（LAT）极值——尤其是 **S5** 具有全场唯一高达 `|-20|/64`（偏差 $5/16$）的极强线性近似。
- **复现步骤**：穷举 DES 全部 8 个 6×4 S 盒的 $63 \times 15$ 非零输入输出掩码对，验证 `S1..S8` 峰值分别为 `18, 16, 16, 16, 20, 14, 18, 16` 并定位 S5 签名偏差 `-20`（掩码 `a=0x8, b=0xf`）；同时用 `des_trail.search(rounds=4)` 验证 4 轮差分特征（`-19.227`）并测定 DES 全轮雪崩均值（`0.50171`）。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`0.32s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper curated-2025-des-ml-linear`
- **des_sbox_max_abs_lat**：`S1=18`, `S2=16`, `S3=16`, `S4=16`, `S5=20`, `S6=14`, `S7=18`, `S8=16`
- **des_s5_peak_mask**：`a_hex=0x8`, `b_hex=0xf`, `signed_bias=-20`
- **des_4r_diff_log2**：`-19.22686079328031`
- **des_4r_verified**：`True`
- **des_avalanche_mean**：`0.50171`

## 4. 易错陷阱与方法边界
- DES S 盒索引在不同实现中有 `(row<<4)|col` 与原始 6-bit `(b5..b0)` 两种排布，对应输入掩码比特位序需与查表约定一致。
- S 盒单轮极值偏差需与轮函数扩张置换 E 和 P 置换联立才能构成迭代多轮线性近似。

## 5. 复现入口与关联文件
- Agent 工具：`evaluate_avalanche`、`reproduce_paper`
- 命令行：`symagent repro-paper curated-2025-des-ml-linear --json`
- [des_trail.py](file:///d:/毕设相关/symagent/src/symagent/analysis/des_trail.py)
- [paper_repro_batch2.py](file:///d:/毕设相关/symagent/src/symagent/analysis/paper_repro_batch2.py)

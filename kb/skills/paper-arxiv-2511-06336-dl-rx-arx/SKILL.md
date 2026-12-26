---
name: paper-arxiv-2511-06336-dl-rx-arx
description: "Paper reproduction playbook for Enhancing Deep Learning-Based Rotational-XOR Attacks on Lightweight Block Ciphers Simon32/64 and Simeck32/64 (2025, arxiv-2511-06336): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, rotational-XOR, RX, SPECK, SIMON, ML, ARX, arxiv-2511-06336]
---

# 论文复现指南：轻量 ARX（SPECK/SIMON）旋转异或（RX）精确概率与机器学习区分器（2025）

## 1. 论文信息与边界声明
- **论文**：Chengcai Liu, Siwei Chen, Zejun Xiang, Shasha Zhang, Xiangyong Zeng, *"Enhancing Deep Learning-Based Rotational-XOR Attacks on Lightweight Block Ciphers Simon32/64 and Simeck32/64"*（arXiv 2511.06336, 2025；分类 `1.1-G`；库内 slug `arxiv-2511-06336`）。
- **原始链接**：https://arxiv.org/abs/2511.06336
- **严格边界**：核验 Ashur–Liu 精确模加 RX 概率、SPECK32/64 3 轮 fresh-key RX 区分器与 4 轮 ML 区分器；不含深度 ResNet RX 联合训练。

## 2. 核心方法与建模要点
- **旋转异或（Rotational-XOR）理论**：Ashur & Liu 证明在移位量 $\gamma$ 下模加保持旋转关系的精确概率可由 $O(n)$ 进位自动机公式闭式求得（如 16-bit 零异或差分 $\gamma=1$ 概率精确为 `0.375011`），可与深度学习/ML 特征分类器联合提升 ARX 低轮区分能力。
- **复现内容**：调用 `rotational_xor.rx_add_prob` 核验精确模加 RX 概率，用 `evaluate_speck32_rx` 实证 SPECK32/64 3 轮 fresh-key RX 区分器，并用 `evaluate_feature_distinguisher` 验证 4 轮 SPECK32 ML 区分准确率（**86.0%**）。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`0.128s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper arxiv-2511-06336`
- **ashur_liu_rx_000_prob**：`0.375011`
- **speck32_3r_rx_verified**：`True`
- **speck32_3r_rx_z_score**：`None`
- **speck32_4r_ml_test_acc**：`0.86`

## 4. 易错陷阱与方法边界
- RX 分析需要明文对与轮密钥同时满足旋转差分（属于相关密钥模型），单密钥模型下轮常数会破坏纯旋转传播。
- 忽略最高位向最低位回绕（wrap-around carry）会导致模加 RX 概率公式出错。

## 5. 复现入口与关联文件
- Agent 工具：`analyze_rotational_xor`、`run_advanced_primitive`、`reproduce_paper`
- 命令行：`symagent repro-paper arxiv-2511-06336 --json`
- [rotational_xor.py](file:///d:/毕设相关/symagent/src/symagent/analysis/rotational_xor.py)
- [advanced_primitives.py](file:///d:/毕设相关/symagent/src/symagent/analysis/advanced_primitives.py)

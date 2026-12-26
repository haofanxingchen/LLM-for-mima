---
name: paper-eprint-2026-328-neuralcpa
description: "Paper reproduction playbook for NeuralCPA: A Deep Learning Perspective on Chosen-Plaintext Attacks (2026, eprint-2026-328): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, NeuralCPA, neural-distinguisher, ML, fresh-key, PRESENT, SPECK, eprint-2026-328]
---

# 论文复现指南：NeuralCPA — 选择明文统计机器学习区分器与阴性对照（2026）

## 1. 论文信息与边界声明
- **论文**：Xuanya Zhu, Liqun Chen, Yangguang Tian, Gaofei Wu, Xiatian Zhu, *"NeuralCPA: A Deep Learning Perspective on Chosen-Plaintext Attacks"*（ePrint 2026/328, 2026；分类 `1.1-A`；库内 slug `eprint-2026-328`）。
- **原始链接**：https://eprint.iacr.org/2026/328
- **严格边界**：在 PRESENT 3 轮与 SPECK32/64 4 轮上用严格 fresh-key 训练/测试隔离的轻量 ML 特征分类器验证 CPA 区分优势与高轮阴性对照；非 GPU ResNet 深度网络。

## 2. 核心方法与建模要点
- **核心思想**：将选择明文区分（CPA）形式化为“真实固定输入差分密文对 vs 均匀随机密文对”的二分类问题，从密文对中提取可解释比特差分、nibble 活跃标记及汉明重量特征。
- **严格防泄漏实验协议**：调用 `advanced_primitives.evaluate_feature_distinguisher` 对 PRESENT 3 轮与 SPECK32/64 4 轮生成严格隔离的 fresh-key 训练集（1000 对）与测试集（1000 对），训练 L2 正则逻辑回归分类器，并同步在更高轮（PRESENT 7r / SPECK32 8r）跑阴性对照（negative control）确认准确率回落至 ~50%，彻底排除数据泄漏。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`0.674s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper eprint-2026-328`
- **present_3r_test_acc**：`0.986`
- **present_3r_test_z**：`30.737`
- **present_7r_control_acc**：`0.5133`
- **speck32_4r_test_acc**：`0.86`
- **speck32_4r_test_z**：`22.768`
- **speck32_8r_control_acc**：`0.5067`

## 4. 易错陷阱与方法边界
- 训练集与测试集共享密钥或明文种子会导致虚假高准确率；必须强制每对样本独立随机密钥。
- 缺少高轮阴性对照或二项检验 $z$-score 时，微弱高于 50% 的波动极易被误报为有效区分器。

## 5. 复现入口与关联文件
- Agent 工具：`run_advanced_primitive`、`reproduce_paper`
- 命令行：`symagent repro-paper eprint-2026-328 --json`
- [advanced_primitives.py](file:///d:/毕设相关/symagent/src/symagent/analysis/advanced_primitives.py)
- [paper_repro_suite.py](file:///d:/毕设相关/symagent/src/symagent/analysis/paper_repro_suite.py)

---
name: paper-eprint-2026-2382-chacha-neural
description: "Paper reproduction playbook for Differential-Neural Cryptanalysis of ChaCha and Related ARX Stream Ciphers (2026, eprint-2026-2382): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, ChaCha20, differential-neural, ML, ARX, fresh-key, eprint-2026-2382]
---

# 论文复现指南：ChaCha 与 ARX 流密码的差分-神经区分器及高轮阴性对照（2026）

## 1. 论文信息与边界声明
- **论文**：Nimai Parsa, Nitin Kumar Sharma, *"Differential-Neural Cryptanalysis of ChaCha and Related ARX Stream Ciphers"*（ePrint 2026/2382, 2026；分类 `1.1-A`；库内 slug `eprint-2026-2382`）。
- **原始链接**：https://eprint.iacr.org/2026/2382
- **严格边界**：在 2 轮 ChaCha20 上用严格 fresh-key 隔离的 ML 特征分类器验证差分-神经区分能力及 6 轮阴性对照；非 GPU 深度残差网络 7 轮攻击。

## 2. 核心方法与建模要点
- **核心思路**：对缩减轮 ChaCha20 注入 Nonce 单比特差分（第 13 字第 6 比特），从输出 16 个 32-bit 差分字中抽取每字 LSB/MSB 与归一化汉明重量构成 33 维可解释特征，用严格 fresh-key 隔离的训练/测试集（各 800 对）训练 L2 正则逻辑分类器。
- **防过拟合阴性对照**：在 2 轮 ChaCha20 取得测试集 **88.88%** 区分准确率（$z = 21.99$），而同一特征与模型在 6 轮阴性对照上回落至 **51.25%**（$z = 0.50$），同时联验 `stream_qr.search('chacha20')` 差分轨迹（`-4.0`）。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`0.338s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper eprint-2026-2382`
- **chacha_2r_ml_test_acc**：`0.8888`
- **chacha_2r_ml_test_z**：`21.99`
- **chacha_6r_control_acc**：`0.5125`
- **chacha_6r_control_z**：`0.5`
- **qr_trail_log2**：`-4.0`

## 4. 易错陷阱与方法边界
- 若训练与测试复用同一密钥或 Nonce 序列，分类器会记忆密钥流而非学习轮函数差分结构。
- ARX 模加进位使高位比特与低位比特的差分传播速度截然不同，仅看 LSB 会遗漏高位特征。

## 5. 复现入口与关联文件
- Agent 工具：`run_advanced_primitive`、`reproduce_paper`
- 命令行：`symagent repro-paper eprint-2026-2382 --json`
- [paper_repro_batch2.py](file:///d:/毕设相关/symagent/src/symagent/analysis/paper_repro_batch2.py)
- [stream_qr.py](file:///d:/毕设相关/symagent/src/symagent/analysis/stream_qr.py)

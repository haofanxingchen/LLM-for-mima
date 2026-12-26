---
name: paper-eprint-2025-852-neural-integral
description: "Paper reproduction playbook for Neural-Inspired Advances in Integral Cryptanalysis (2025, eprint-2025-852): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, neural-integral, integral, ML, PRESENT, fresh-key, eprint-2025-852]
---

# 论文复现指南：神经启发积分分析：PRESENT 3 轮精确积分与 ML 区分器对照（2025）

## 1. 论文信息与边界声明
- **论文**：Zhang, Yao, Shi, Chai, Guo, Wang, *"Neural-Inspired Advances in Integral Cryptanalysis"*（ePrint 2025/852, 2025；分类 `1.1-E`；库内 slug `eprint-2025-852`）。
- **原始链接**：https://eprint.iacr.org/2025/852
- **严格边界**：在 PRESENT 3 轮上对比 4-bit 经验积分（64 平衡比特）与 fresh-key ML 区分器优势；不含深度学习高阶积分自动发现框架。

## 2. 核心方法与建模要点
- **研究思路**：将传统代数积分区分器（枚举 $2^d$ 个活跃输入比特集合验证输出异或和恒为 0）与数据驱动的统计 ML 区分器置于同一缩减轮密码上并列评估，观察两者的样本需求与特征重合度。
- **复现实验**：在 PRESENT 3 轮上：(1) 调用 `integral_eval.evaluate('present', 3, [0,1,2,3])` 仅需 $2^4=16$ 个明文即在 4 组随机密钥下验证全部 64 个输出比特平衡；(2) 调用 `evaluate_feature_distinguisher('present', 3, 0x1)` 在 fresh-key 测试集取得 99.75%（$z=28.14$）区分准确率。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`0.392s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper eprint-2025-852`
- **present_3r_integral_balanced_bits**：`64`
- **present_3r_integral_data_log2**：`4`
- **present_3r_ml_test_acc**：`0.9975`
- **present_3r_ml_test_z**：`28.143`

## 4. 易错陷阱与方法边界
- 经验积分（少数随机密钥下异或和为 0）属于强经验证据，严格证明需配合 `search_division_property`。
- 对比传统积分与 ML 区分器时需同时报告数据量（$2^4$ vs 1600 样本）而非只比较准确率。

## 5. 复现入口与关联文件
- Agent 工具：`run_advanced_primitive`、`reproduce_paper`
- 命令行：`symagent repro-paper eprint-2025-852 --json`
- [integral_eval.py](file:///d:/毕设相关/symagent/src/symagent/analysis/integral_eval.py)
- [advanced_primitives.py](file:///d:/毕设相关/symagent/src/symagent/analysis/advanced_primitives.py)

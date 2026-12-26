---
name: paper-eprint-2025-197-nonlinear-filter-fca
description: "Paper reproduction playbook for Cryptanalysis of a nonlinear filter-based stream cipher (2025, eprint-2025-197): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, nonlinear-filter, Geffe, fast-correlation, Walsh, stream-cipher, eprint-2025-197]
---

# 论文复现指南：非线性滤波/组合器流密码的 Walsh 偏差与多噪声档位快速相关恢复（2025）

## 1. 论文信息与边界声明
- **论文**：Tim Beyne, Michiel Verbauwhede, *"Cryptanalysis of a nonlinear filter-based stream cipher"*（ePrint 2025/197, 2025；分类 `1.1-G`；库内 slug `eprint-2025-197`）。
- **原始链接**：https://eprint.iacr.org/2025/197
- **严格边界**：精确核验 Geffe 非线性组合器偏差（0.25）并在 ε=0.25 与 ε=0.20 两档噪声下 100% 恢复 10-bit LFSR 秘密初始状态；不含特定高阶多变量滤波流密码全状态破解。

## 2. 核心方法与建模要点
- **相关免疫性缺失**：以经典 Geffe 组合器 $f(x_0, x_1, x_2) = x_0 x_1 \oplus (1 \oplus x_0) x_2$ 为例，其输出与 $x_1$ 严格相等的概率为 $6/8 = 0.75$（偏差 $\epsilon = 0.25$），违背一阶相关免疫性，直接暴露给分治快速相关攻击。
- **复现验证**：穷举真值表精确核验 Geffe 偏差 `0.25`，再调用 `fast_correlation_lfsr_attack` 分别在 $\epsilon = 0.25$（768 bit 密钥流）与更强噪声 $\epsilon = 0.20$（1024 bit 密钥流）两档信道下执行 LLR 译码，两档均将译码后误码率降至 **`0.0`** 并 100% 恢复秘密初始状态。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`0.163s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper eprint-2025-197`
- **geffe_exact_bias_x1**：`0.25`
- **fca_eps025_recovered**：`True`
- **fca_eps025_post_ber**：`0.0`
- **fca_eps020_recovered**：`True`
- **fca_eps020_post_ber**：`0.0`

## 4. 易错陷阱与方法边界
- 当偏差 $\epsilon$ 降至 0.15 以下时，所需密钥流长度按 $O(\epsilon^{-2})$ 剧增，同时需要更多低重量校验倍式以维持置信传播收敛。
- 现代滤波生成器通过高阶相关免疫性与高非线性度联合抑制单一线性逼近，需考虑多输出组合逼近。

## 5. 复现入口与关联文件
- Agent 工具：`run_advanced_primitive`、`reproduce_paper`
- 命令行：`symagent repro-paper eprint-2025-197 --json`
- [nextgen_primitives.py](file:///d:/毕设相关/symagent/src/symagent/analysis/nextgen_primitives.py)

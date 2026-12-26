---
name: paper-chu2018-simon-integral
description: "Paper reproduction playbook for Improved Integral Attacks on SIMON32 and SIMON48 with Dynamic Key-Guessing Techniques (2018, chu2018integral): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, SIMON, integral, balanced-bits, differential-hull, ARX, chu2018integral]
---

# 论文复现指南：SIMON32/64 积分平衡比特实测与差分壳核验（2018）

## 1. 论文信息与边界声明
- **论文**：Zhihui Chu, Huaifeng Chen, Xiaoyun Wang, Xiaoyang Dong, Lu Li, *"Improved Integral Attacks on SIMON32 and SIMON48 with Dynamic Key-Guessing Techniques"*（Security and Communication Networks 2018, 2018；分类 `1.1-E`；库内 slug `chu2018integral`）。
- **原始链接**：https://doi.org/10.1155/2018/5160237
- **严格边界**：验证 SIMON32/64 6 轮差分与壳下界，并在 5 轮 SIMON32/64 上实测 4-bit 立方（16 明文、4 组 fresh keys）平衡比特；不含 21 轮动态密钥猜测积分攻击。

## 2. 核心方法与建模要点
- **二次轮函数积分优势**：SIMON 每轮仅含 1 次按位与（代数次数 2），使代数次数随轮数增长缓慢，低维活跃输入立方即可穿透多轮保持大量输出比特平衡。
- **复现实验**：(1) 用 `simon_diff.search(6)` 与 `simon_hull.estimate(6)` 核验 SIMON32/64 6 轮差分权值（`12.0`）与壳下界（`-12.0`）；(2) 直接调用 `SimonCipher(..., word_bits=16, rounds=5)` 枚举右字低 4 比特（16 个明文、4 组 fresh keys），实证 5 轮后仍有 **28/32** 个输出比特严格平衡。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`0.52s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper chu2018integral`
- **simon32_6r_diff_weight**：`12.0`
- **simon32_6r_hull_log2**：`-12.0`
- **simon32_5r_4bit_integral_balanced_bits**：`28`

## 4. 易错陷阱与方法边界
- SIMON 的 1-bit 与 8-bit 循环移位导致不同输入比特位置的代数次数增长略有差异，选定活跃立方位置很关键。
- 经验 4 组密钥验证平衡比特属于经验证据，严谨论文声明需补比特可分性证明。

## 5. 复现入口与关联文件
- Agent 工具：`run_hull`、`reproduce_paper`
- 命令行：`symagent repro-paper chu2018integral --json`
- [simon_diff.py](file:///d:/毕设相关/symagent/src/symagent/analysis/simon_diff.py)
- [simon_hull.py](file:///d:/毕设相关/symagent/src/symagent/analysis/simon_hull.py)
- [simon.py](file:///d:/毕设相关/symagent/src/symagent/ciphers/simon.py)

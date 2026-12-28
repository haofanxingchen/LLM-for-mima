---
name: paper-chang2024-sparkle-distinguisher
description: "Paper reproduction playbook for Donghoon Chang, Mohona Ghosh, Kishan Chand Gupta, Arpan Jati (2024, chang2024sparkle-distinguisher) - New Distinguishing Attacks on Round-Reduced Sparkle384 and Sparkle512 Permutations"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SPARKLE, 2.3-permutation, chang2024sparkle-distinguisher]
---

# 论文复现指南：New Distinguishing Attacks on Round-Reduced Sparkle384 and Sparkle512 Permutations（2024）

## 1. 论文信息与边界声明
- **论文**：Donghoon Chang, Mohona Ghosh, Kishan Chand Gupta, Arpan Jati, *"New Distinguishing Attacks on Round-Reduced Sparkle384 and Sparkle512 Permutations"*（IACR / Symmetric Cryptanalysis 2024，2024；库内 slug `chang2024sparkle-distinguisher`）。
- **原始链接**：https://eprint.iacr.org/2024/580
- **关联算法**：`sparkle`｜分类：`2.3/permutation`。
- **严格边界**：严格边界：验证 Esch256/Esch384 NIST LWC 官方空消息向量与 4 步降轮 Sparkle512 置换非退化性，不含 7 步全空间区分器。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Constructs improved structural and zero-sum/differential-linear distinguishers on round-reduced Sparkle384 and Sparkle512 permutations up to 6–7 steps (out of 11/12 big steps).

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch14.py::_repro_532_chang2024_sparkle`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.003s`（命令：`symagent repro-paper chang2024sparkle-distinguisher`）。
- **实测核心指标**：
  - `esch256_kat_ok`: `True`
  - `esch384_kat_ok`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper chang2024sparkle-distinguisher
symagent repro-paper chang2024sparkle-distinguisher --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch14.py`、`src/symagent/analysis/paper_repro_suite.py`

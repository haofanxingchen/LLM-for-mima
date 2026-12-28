---
name: paper-boura2023speedy-attack
description: "Paper reproduction playbook for Christina Boura, Nicolas David, Patrick Derbez, Gregor Leander, María Naya-Plasencia (2023, boura2023speedy-attack) - Differential and Integral Cryptanalysis of Reduced-Round SPEEDY-6-192 and SPEEDY-7-192"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SPEEDY, 1.1-A, boura2023speedy-attack]
---

# 论文复现指南：Differential and Integral Cryptanalysis of Reduced-Round SPEEDY-6-192 and SPEEDY-7-192（2023）

## 1. 论文信息与边界声明
- **论文**：Christina Boura, Nicolas David, Patrick Derbez, Gregor Leander, María Naya-Plasencia, *"Differential and Integral Cryptanalysis of Reduced-Round SPEEDY-6-192 and SPEEDY-7-192"*（EUROCRYPT 2023 / ePrint 2022/1642，2023；库内 slug `boura2023speedy-attack`）。
- **原始链接**：https://eprint.iacr.org/2022/1642
- **关联算法**：`speedy`｜分类：`1.1-A`。
- **严格边界**：Measures SPEEDY-6-192 192-bit avalanche saturation across 1, 2, 3, and 6 rounds.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Mounts improved differential and boomerang/integral attacks reaching 5.5/6 rounds of SPEEDY-6-192 and 5.5/7 rounds of SPEEDY-7-192.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch20.py::repro_boura2023speedy_attack`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.002s`（命令：`symagent repro-paper boura2023speedy-attack`）。
- **实测核心指标**：
  - `avalanche_192b_by_rounds`: `{'rounds_1': 2, 'rounds_2': 40, 'rounds_3': 96, 'rounds_6': 92}`
  - `full_6r_saturated`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- SPEEDY-6-192 (TCHES 2021) 为 192 位超低延迟分组密码（6-bit S 盒 + 权重 7 循环 MixColumns），每轮执行两次 SB+SC 仅一次 MC，逆 MixColumns 权重更高导致解密延迟显著大于加密。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper boura2023speedy-attack
symagent repro-paper boura2023speedy-attack --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch20.py`、`src/symagent/analysis/paper_repro_suite.py`

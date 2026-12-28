---
name: paper-dobraunig2020spook-attack
description: "Paper reproduction playbook for Christoph Dobraunig, Maria Eichlseder, Lorenzo Grassi, Virginie Lallemand, Gregor Leander, Eik List, Florian Mendel, Christian Rechberger (2020, dobraunig2020spook-attack) - Cryptanalysis of Round-Reduced Clyde-128 and Shadow-512 in Spook"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SPOOK, 1.1-A, dobraunig2020spook-attack]
---

# 论文复现指南：Cryptanalysis of Round-Reduced Clyde-128 and Shadow-512 in Spook（2020）

## 1. 论文信息与边界声明
- **论文**：Christoph Dobraunig, Maria Eichlseder, Lorenzo Grassi, Virginie Lallemand, Gregor Leander, Eik List, Florian Mendel, Christian Rechberger, *"Cryptanalysis of Round-Reduced Clyde-128 and Shadow-512 in Spook"*（ePrint 2020/502 / NIST LWC Workshop，2020；库内 slug `dobraunig2020spook-attack`）。
- **原始链接**：https://eprint.iacr.org/2020/502
- **关联算法**：`spook`｜分类：`1.1-A`。
- **严格边界**：Measures Clyde-128 1-bit plaintext avalanche progression across 1, 2, 4, and full 6 steps (12 rounds).

## 2. 论文核心要点
- **核心摘要与技术贡献**：Evaluates round-reduced Clyde-128 (up to 4/6 steps = 8/12 rounds) and Shadow-512 against integral, differential, and impossible-differential attacks.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch20.py::repro_dobraunig2020spook_attack`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper dobraunig2020spook-attack`）。
- **实测核心指标**：
  - `avalanche_by_steps`: `{'steps_1': 47, 'steps_2': 64, 'steps_4': 58, 'steps_6': 64}`
  - `full_6step_saturated`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- Spook/Clyde-128 (ToSC 2020) 采用 4-AND 比特切片 4-bit S 盒与 64 位双字 L-box，每步包含 2 轮 S-box+L-box 与 1 次 Tweakey 注入，适合一阶/高阶掩码防侧信道实现。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper dobraunig2020spook-attack
symagent repro-paper dobraunig2020spook-attack --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch20.py`、`src/symagent/analysis/paper_repro_suite.py`

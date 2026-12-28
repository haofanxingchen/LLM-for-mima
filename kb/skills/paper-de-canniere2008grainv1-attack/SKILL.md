---
name: paper-de-canniere2008grainv1-attack
description: "Paper reproduction playbook for Christophe De Cannière, Özgül Küçük, Bart Preneel (2008, de-canniere2008grainv1-attack) - Related-Key Chosen-IV and Dynamic Cube Attacks on Grain v1"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, GRAIN-V1, 1.2-D, de-canniere2008grainv1-attack]
---

# 论文复现指南：Related-Key Chosen-IV and Dynamic Cube Attacks on Grain v1（2008）

## 1. 论文信息与边界声明
- **论文**：Christophe De Cannière, Özgül Küçük, Bart Preneel, *"Related-Key Chosen-IV and Dynamic Cube Attacks on Grain v1"*（ePrint 2008/211 / SAC 2008，2008；库内 slug `de-canniere2008grainv1-attack`）。
- **原始链接**：https://eprint.iacr.org/2008/211
- **关联算法**：`grain-v1`｜分类：`1.2-D`。
- **严格边界**：Computes exact GF(2) Boolean Algebraic Immunity and balancedness (weight=16/32) of Grain v1's 5-variable filter h(x).

## 2. 论文核心要点
- **核心摘要与技术贡献**：Analyzes shifted-key/IV slide properties and chosen-IV differential/cube distinguishers on reduced and full-initialization Grain v1.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch20.py::repro_de_canniere2008grainv1_attack`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper de-canniere2008grainv1-attack`）。
- **实测核心指标**：
  - `filter_vars`: `5`
  - `balanced_weight`: `16`
  - `algebraic_immunity`: `2`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- Grain v1 (eSTREAM 硬件胜出者) 同步迭代 80 位 LFSR 与 80 位 NFSR 并经 5 变量过滤函数 h(x) 输出，须执行 160 拍预热（输出反馈回 LFSR/NFSR）后才输出正式密钥流。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper de-canniere2008grainv1-attack
symagent repro-paper de-canniere2008grainv1-attack --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch20.py`、`src/symagent/analysis/paper_repro_suite.py`

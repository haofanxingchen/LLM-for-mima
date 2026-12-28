---
name: paper-xiang2023milp-rebound-aes
description: "Paper reproduction playbook for Zejun Xiang, Wentao Zhang, Zhenzhen Bao, Dongdai Lin (2023, xiang2023milp-rebound-aes) - Automatic Search for Rebound Attacks on AES-Like Permutations with MILP"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, GROESTL, WHIRLPOOL, HARAKA, SKINNY, LED, rebound-automated, xiang2023milp-rebound-aes]
---

# 论文复现指南：Automatic Search for Rebound Attacks on AES-Like Permutations with MILP（2023）

## 1. 论文信息与边界声明
- **论文**：Zejun Xiang, Wentao Zhang, Zhenzhen Bao, Dongdai Lin, *"Automatic Search for Rebound Attacks on AES-Like Permutations with MILP"*（IACR ToSC 2023 (Automated Rebound MILP Modeling)，2023；库内 slug `xiang2023milp-rebound-aes`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2023.i2
- **关联算法**：`aes`, `groestl`, `whirlpool`, `haraka`, `skinny`, `led`｜分类：`rebound/automated`。
- **严格边界**：Unified automated rebound degree-of-freedom and outbound probability benchmark across 6 AES-like primitives.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Models both inbound degrees of freedom and outbound truncated differential propagation directly inside MILP/CP-SAT to automatically discover optimal rebound distinguishers on AES-like permutations.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch18.py::repro_xiang2023milp_rebound_aes`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.002s`（命令：`symagent repro-paper xiang2023milp-rebound-aes`）。
- **实测核心指标**：
  - `ciphers_audited`: `['aes', 'groestl', 'whirlpool', 'haraka', 'skinny', 'led']`
  - `all_rebound_models_verified`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper xiang2023milp-rebound-aes
symagent repro-paper xiang2023milp-rebound-aes --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch18.py`、`src/symagent/analysis/paper_repro_suite.py`

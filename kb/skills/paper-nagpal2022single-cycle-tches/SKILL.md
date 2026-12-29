---
name: paper-nagpal2022single-cycle-tches
description: "Paper reproduction playbook for Rishub Nagpal, Barbara Gigerl, Robert Primas, Stefan Mangard (2022, nagpal2022single-cycle-tches) - Riding the Waves Towards Generic Single-Cycle Masking in Hardware"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, ASCON, PRINCE, AES, side-channel-masking, nagpal2022single-cycle-tches]
---

# 论文复现指南：Riding the Waves Towards Generic Single-Cycle Masking in Hardware（2022）

## 1. 论文信息与边界声明
- **论文**：Rishub Nagpal, Barbara Gigerl, Robert Primas, Stefan Mangard, *"Riding the Waves Towards Generic Single-Cycle Masking in Hardware"*（IACR TCHES 2022(4)，2022；库内 slug `nagpal2022single-cycle-tches`）。
- **原始链接**：https://doi.org/10.46586/tches.v2022.i4.693-717
- **关联算法**：`ascon`, `prince`, `aes`｜分类：`side-channel-masking`。
- **严格边界**：穷举验证一阶布尔掩码 AND 门的功能正确性与单探针均匀分布 [4, 4] 探针安全性。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Proposes glitch-extended probing-secure single-cycle hardware masking using dual-rail wave-dynamic logic, achieving low-latency side-channel protection for PRINCE and Ascon S-boxes.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch30.py::_repro_nagpal2022single_cycle`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper nagpal2022single-cycle-tches`）。
- **实测核心指标**：
  - `verified`: `True`
  - `masked_and_correctness`: `True`
  - `first_order_probing_uniform_z0`: `True`
  - `probe_z0_counts_by_secret`: `{'00': [4, 4], '01': [4, 4], '10': [4, 4], '11': [4, 4]}`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper nagpal2022single-cycle-tches
symagent repro-paper nagpal2022single-cycle-tches --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch30.py`、`src/symagent/analysis/paper_repro_suite.py`

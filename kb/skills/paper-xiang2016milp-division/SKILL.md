---
name: paper-xiang2016milp-division
description: "Paper reproduction playbook for Zejun Xiang, Wentao Zhang, Zhenzhen Bao, Dongdai Lin (2016, xiang2016milp-division) - Applying MILP Method to Searching Integral Distinguishers Based on Division Property for 6 Lightweight Block Ciphers"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, PRESENT, GIFT, SIMON, SIMECK, LBLOCK, TWINE, 1.1-F, xiang2016milp-division]
---

# 论文复现指南：Applying MILP Method to Searching Integral Distinguishers Based on Division Property for 6 Lightweight Block Ciphers（2016）

## 1. 论文信息与边界声明
- **论文**：Zejun Xiang, Wentao Zhang, Zhenzhen Bao, Dongdai Lin, *"Applying MILP Method to Searching Integral Distinguishers Based on Division Property for 6 Lightweight Block Ciphers"*（ASIACRYPT 2016 (LNCS 10031)，2016；库内 slug `xiang2016milp-division`）。
- **原始链接**：https://doi.org/10.1007/978-3-662-53887-6_24
- **关联算法**：`present`, `gift`, `simon`, `simeck`, `lblock`, `twine`｜分类：`1.1-F`。
- **严格边界**：Live division property integral distinguisher verification on 4-round PRESENT.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch22.py::repro_xiang2016milp_division`（确定性实时计算与自动断言核验）。
- **实测耗时**：`4.414s`（命令：`symagent repro-paper xiang2016milp-division`）。
- **实测核心指标**：
  - `paper_slug`: `xiang2016milp-division`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `PRESENT 4-round bit-based division property integral distinguisher proven OPTIMAL`
  - `metrics`: `{'rounds': 4, 'checked_bits': 8, 'balanced_count': 8}`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper xiang2016milp-division
symagent repro-paper xiang2016milp-division --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch22.py`、`src/symagent/analysis/paper_repro_suite.py`

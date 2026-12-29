---
name: paper-yang2022dbct-tosc
description: "Paper reproduction playbook for Qingyu Yang, Ling Song, Siwei Sun, Danping Shi, Lizhong Hu (2022, yang2022dbct-tosc) - New Properties of the Double Boomerang Connectivity Table"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, SKINNY, PRESENT, boomerang, yang2022dbct-tosc]
---

# 论文复现指南：New Properties of the Double Boomerang Connectivity Table（2022）

## 1. 论文信息与边界声明
- **论文**：Qingyu Yang, Ling Song, Siwei Sun, Danping Shi, Lizhong Hu, *"New Properties of the Double Boomerang Connectivity Table"*（ToSC 2022(4)，2022；库内 slug `yang2022dbct-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2022.i4.208-242
- **关联算法**：`aes`, `skinny`, `present`｜分类：`boomerang`。
- **严格边界**：ToSC 2022 DBCT: exact PRESENT BCT uniformity=16 & 4-CBC contrast check

## 2. 论文核心要点
- **核心摘要与技术贡献**：Establishes structural invariants and uniformity bounds for the Double Boomerang Connectivity Table (DBCT), tightening multi-round sandwich probability estimation for 4-bit and 8-bit S-box SPNs.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch29.py::repro_yang2022dbct_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.008s`（命令：`symagent repro-paper yang2022dbct-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `yang2022dbct-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `ToSC 2022 Yang et al. DBCT: exact PRESENT 4-bit S-box BCT uniformity=16 & 4-cipher CBC contrast verified`
  - `metrics`: `{'present_bct_uniformity': 16, 'cbc_contrast_ciphers': 4}`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper yang2022dbct-tosc
symagent repro-paper yang2022dbct-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch29.py`、`src/symagent/analysis/paper_repro_suite.py`

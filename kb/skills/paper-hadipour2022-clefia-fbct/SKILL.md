---
name: paper-hadipour2022-clefia-fbct
description: "Paper reproduction playbook for Hosein Hadipour, Marcel Nageler, Maria Eichlseder (2022, hadipour2022clefia-id) - Throwing Boomerangs into Feistel Structures: Application to CLEFIA, WARP, LBlock, LBlock-s and TWINE"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, CLEFIA, WARP, TWINE, 2.1-boomerang, hadipour2022clefia-id]
---

# 论文复现指南：Throwing Boomerangs into Feistel Structures: Application to CLEFIA, WARP, LBlock, LBlock-s and TWINE（2022）

## 1. 论文信息与边界声明
- **论文**：Hosein Hadipour, Marcel Nageler, Maria Eichlseder, *"Throwing Boomerangs into Feistel Structures: Application to CLEFIA, WARP, LBlock, LBlock-s and TWINE"*（IACR ToSC 2022(3), pp. 271-302，2022；库内 slug `hadipour2022clefia-id`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2022.i3.271-302
- **关联算法**：`clefia`, `warp`, `twine`｜分类：`2.1/boomerang`。
- **严格边界**：严格边界：联检 CLEFIA-128、WARP-128 与 TWINE-80 三类广义 Feistel 密码参考实现往返一致性，不含完整 13/26/24 轮 CP 密钥恢复。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Develops CP/MILP-based Feistel boomerang connectivity modeling (FBCT), yielding improved single-key rectangle and boomerang attacks on CLEFIA (12–13r), WARP (26/41r SK), LBlock (23–24r), and TWINE (23–24r SK).

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch14.py::_repro_531_hadipour2022_clefia_fbct`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.004s`（命令：`symagent repro-paper hadipour2022clefia-id`）。
- **实测核心指标**：
  - `clefia_ok`: `True`
  - `warp_ok`: `True`
  - `twine_ok`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper hadipour2022clefia-id
symagent repro-paper hadipour2022clefia-id --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch14.py`、`src/symagent/analysis/paper_repro_suite.py`

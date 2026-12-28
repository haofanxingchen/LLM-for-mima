---
name: paper-song2019bct-revisited-tosc
description: "Paper reproduction playbook for Ling Song, Xianrui Qin, Lei Hu (2019, song2019bct-revisited-tosc) - Boomerang Connectivity Table Revisited: Generalized BCT & Application to SKINNY and AES"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SKINNY, AES, GIFT, PRESENT, 1.1-E, song2019bct-revisited-tosc]
---

# 论文复现指南：Boomerang Connectivity Table Revisited: Generalized BCT & Application to SKINNY and AES（2019）

## 1. 论文信息与边界声明
- **论文**：Ling Song, Xianrui Qin, Lei Hu, *"Boomerang Connectivity Table Revisited: Generalized BCT & Application to SKINNY and AES"*（IACR ToSC 2019(1)，2019；库内 slug `song2019bct-revisited-tosc`）。
- **原始链接**：https://tosc.iacr.org/index.php/ToSC/article/view/7399
- **关联算法**：`skinny`, `aes`, `gift`, `present`｜分类：`1.1-E`。
- **严格边界**：Audits exact BCT/FBCT/DLCT profiles of SKINNY-4 and SKINNY-8 S-boxes.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch23.py::repro_song2019bct_revisited_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.162s`（命令：`symagent repro-paper song2019bct-revisited-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `song2019bct-revisited-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `SKINNY-4 and SKINNY-8 exact BCT/FBCT/DLCT profiles verified`
  - `metrics`: `{'skinny_sboxes_audited': 2}`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper song2019bct-revisited-tosc
symagent repro-paper song2019bct-revisited-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch23.py`、`src/symagent/analysis/paper_repro_suite.py`

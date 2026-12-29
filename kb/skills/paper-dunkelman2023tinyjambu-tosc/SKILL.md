---
name: paper-dunkelman2023tinyjambu-tosc
description: "Paper reproduction playbook for Orr Dunkelman, Shibam Ghosh, Eran Lambooij (2023, dunkelman2023tinyjambu-tosc) - Practical Related-Key Forgery Attacks on Full-Round TinyJAMBU-192/256"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, TINYJAMBU, related-key, dunkelman2023tinyjambu-tosc]
---

# 论文复现指南：Practical Related-Key Forgery Attacks on Full-Round TinyJAMBU-192/256（2023）

## 1. 论文信息与边界声明
- **论文**：Orr Dunkelman, Shibam Ghosh, Eran Lambooij, *"Practical Related-Key Forgery Attacks on Full-Round TinyJAMBU-192/256"*（ToSC 2023(2)，2023；库内 slug `dunkelman2023tinyjambu-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2023.i2.176-188
- **关联算法**：`tinyjambu`｜分类：`related-key`。
- **严格边界**：ToSC 2023 TinyJAMBU-256 128-step key-rotation related-key state equivalence

## 2. 论文核心要点
- **核心摘要与技术贡献**：Demonstrates practical-time related-key universal forgery attacks against full-round NIST LWC finalist TinyJAMBU-192 and TinyJAMBU-256 by exploiting key-word rotation periodicity.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch29.py::repro_dunkelman2023tinyjambu_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper dunkelman2023tinyjambu-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `dunkelman2023tinyjambu-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `ToSC 2023 Dunkelman-Ghosh-Lambooij TinyJAMBU-256 related-key 128-step key-rotation equivalence verified exact`
  - `metrics`: `{'state_bits': 128, 'shift_steps': 128, 'related_key_state_match': True}`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper dunkelman2023tinyjambu-tosc
symagent repro-paper dunkelman2023tinyjambu-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch29.py`、`src/symagent/analysis/paper_repro_suite.py`

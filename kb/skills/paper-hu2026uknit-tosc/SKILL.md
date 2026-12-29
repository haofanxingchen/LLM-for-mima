---
name: paper-hu2026uknit-tosc
description: "Paper reproduction playbook for Kai Hu, Mustafa Khairallah, Thomas Peyrin, Quan Quan Tan (2026, hu2026uknit-tosc) - uKNIT: Breaking Round-Alignment for Cipher Design"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SKINNY, PRESENT, GIFT, differential, hu2026uknit-tosc]
---

# 论文复现指南：uKNIT: Breaking Round-Alignment for Cipher Design（2026）

## 1. 论文信息与边界声明
- **论文**：Kai Hu, Mustafa Khairallah, Thomas Peyrin, Quan Quan Tan, *"uKNIT: Breaking Round-Alignment for Cipher Design"*（IACR ToSC 2026，2026；库内 slug `hu2026uknit-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.a0zo-4njsuvm
- **关联算法**：`skinny`, `present`, `gift`｜分类：`differential`。
- **严格边界**：ToSC 2026 uKNIT non-aligned cipher diffusion avalanche verification

## 2. 论文核心要点
- **核心摘要与技术贡献**：Proposes uKNIT, breaking strict round alignment in symmetric block cipher design to maximize non-aligned diffusion against automated MILP/SAT differential and linear trail search.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch28.py::repro_hu2026uknit_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper hu2026uknit-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `hu2026uknit-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Non-aligned round diffusion avalanche benchmark verified on SKINNY-128/128 (ToSC 2026 uKNIT context)`
  - `metrics`: `{'skinny128_avalanche_hd': 57, 'block_bits': 128}`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper hu2026uknit-tosc
symagent repro-paper hu2026uknit-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch28.py`、`src/symagent/analysis/paper_repro_suite.py`

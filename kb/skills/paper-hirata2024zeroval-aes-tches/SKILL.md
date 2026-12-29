---
name: paper-hirata2024zeroval-aes-tches
description: "Paper reproduction playbook for Haruka Hirata, Daiki Miyahara, Victor Arribas, Yang Li, Noriyuki Miura, Svetla Nikova, Kazuo Sakiyama (2024, hirata2024zeroval-aes-tches) - All You Need Is Fault: Zero-Value Attacks on AES and a New lambda-Detection M&M"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, fault, hirata2024zeroval-aes-tches]
---

# 论文复现指南：All You Need Is Fault: Zero-Value Attacks on AES and a New lambda-Detection M&M（2024）

## 1. 论文信息与边界声明
- **论文**：Haruka Hirata, Daiki Miyahara, Victor Arribas, Yang Li, Noriyuki Miura, Svetla Nikova, Kazuo Sakiyama, *"All You Need Is Fault: Zero-Value Attacks on AES and a New lambda-Detection M&M"*（TCHES 2024(1)，2024；库内 slug `hirata2024zeroval-aes-tches`）。
- **原始链接**：https://doi.org/10.46586/tches.v2024.i1.133-156
- **关联算法**：`aes`｜分类：`fault`。
- **严格边界**：TCHES 2024 Zero-Value stuck-at-0 ineffective fault AES key-byte recovery

## 2. 论文核心要点
- **核心摘要与技术贡献**：Demonstrates fault-only zero-value key recovery against masked AES implementations and proposes a lightweight lambda-detection M&M countermeasure blocking ineffective-fault leakage.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch29.py::repro_hirata2024zeroval_aes_tches`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper hirata2024zeroval-aes-tches`）。
- **实测核心指标**：
  - `paper_slug`: `hirata2024zeroval-aes-tches`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `TCHES 2024 Hirata et al. Zero-Value Fault Attack on AES: ineffective stuck-at-0 fault recovers exact key byte 0xA7`
  - `metrics`: `{'true_key_byte': '0xa7', 'recovered_key_byte': '0xa7', 'exact_recovery': True}`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper hirata2024zeroval-aes-tches
symagent repro-paper hirata2024zeroval-aes-tches --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch29.py`、`src/symagent/analysis/paper_repro_suite.py`

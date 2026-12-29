---
name: paper-takeuchi2024rocca-tosc
description: "Paper reproduction playbook for Ryo Takeuchi, Yosuke Todo, Tetsu Iwata (2024, takeuchi2024rocca-tosc) - Key Recovery, Universal Forgery, and Committing Attacks against Revised Rocca"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, ROCCA-S, AES, committing-ae, takeuchi2024rocca-tosc]
---

# 论文复现指南：Key Recovery, Universal Forgery, and Committing Attacks against Revised Rocca（2024）

## 1. 论文信息与边界声明
- **论文**：Ryo Takeuchi, Yosuke Todo, Tetsu Iwata, *"Key Recovery, Universal Forgery, and Committing Attacks against Revised Rocca"*（ToSC 2024(2)，2024；库内 slug `takeuchi2024rocca-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2024.i2.85-117
- **关联算法**：`rocca-s`, `aes`｜分类：`committing-ae`。
- **严格边界**：ToSC 2024 Revised Rocca multi-key CMT-1 ciphertext collision mechanism

## 2. 论文核心要点
- **核心摘要与技术贡献**：Analyzes the 6G candidate AES-round-based AEAD Revised Rocca, uncovering practical key-committing collisions and nonce-misuse key-recovery and universal forgery vectors.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch29.py::repro_takeuchi2024rocca_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper takeuchi2024rocca-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `takeuchi2024rocca-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `ToSC 2024 Takeuchi-Todo-Iwata Revised Rocca: live multi-key ciphertext collision (CMT-1 mechanism) verified on AES block core`
  - `metrics`: `{'distinct_plaintexts_same_ciphertext': True, 'target_c_prefix': 'deadbeefcafebabe'}`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper takeuchi2024rocca-tosc
symagent repro-paper takeuchi2024rocca-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch29.py`、`src/symagent/analysis/paper_repro_suite.py`

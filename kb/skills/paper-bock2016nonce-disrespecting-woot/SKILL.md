---
name: paper-bock2016nonce-disrespecting-woot
description: "Paper reproduction playbook for Hanno Böck, Aaron Zauner, Sean Devlin, Juraj Somorovsky, Philipp Jovanovic (2016, bock2016nonce-disrespecting-woot) - Nonce-Disrespecting Adversaries: Practical Forgery Attacks on AES-GCM in TLS"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES-GCM, GHASH, mode-attack, bock2016nonce-disrespecting-woot]
---

# 论文复现指南：Nonce-Disrespecting Adversaries: Practical Forgery Attacks on AES-GCM in TLS（2016）

## 1. 论文信息与边界声明
- **论文**：Hanno Böck, Aaron Zauner, Sean Devlin, Juraj Somorovsky, Philipp Jovanovic, *"Nonce-Disrespecting Adversaries: Practical Forgery Attacks on AES-GCM in TLS"*（USENIX WOOT 2016 / ePrint 2016/475，2016；库内 slug `bock2016nonce-disrespecting-woot`）。
- **原始链接**：https://eprint.iacr.org/2016/475
- **关联算法**：`aes-gcm`, `ghash`｜分类：`mode-attack`。
- **严格边界**：Live AES-GCM Forbidden Attack GF(2^128) H recovery & forgery

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch26.py::repro_bock2016nonce_disrespecting_woot`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.027s`（命令：`symagent repro-paper bock2016nonce-disrespecting-woot`）。
- **实测核心指标**：
  - `paper_slug`: `bock2016nonce-disrespecting-woot`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Live AES-GCM Nonce-Reuse Forbidden Attack recovered exact 128-bit H & forged verified ciphertext!`
  - `metrics`: `{'h_recovered': 'b83b533708bf535d0aa6e52980d53b78', 'forged_verified': True}`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper bock2016nonce-disrespecting-woot
symagent repro-paper bock2016nonce-disrespecting-woot --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch26.py`、`src/symagent/analysis/paper_repro_suite.py`

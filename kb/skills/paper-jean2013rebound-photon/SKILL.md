---
name: paper-jean2013rebound-photon
description: "Paper reproduction playbook for Jérémy Jean, María Naya-Plasencia, Thomas Peyrin (2013, jean2013rebound-photon) - Multiple Limited-Birthday Distinguishers and Applications"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, PHOTON, LED, AES, rebound-lightweight, jean2013rebound-photon]
---

# 论文复现指南：Multiple Limited-Birthday Distinguishers and Applications（2013）

## 1. 论文信息与边界声明
- **论文**：Jérémy Jean, María Naya-Plasencia, Thomas Peyrin, *"Multiple Limited-Birthday Distinguishers and Applications"*（SAC 2013 (LNCS 8282, pp. 533-550)，2013；库内 slug `jean2013rebound-photon`）。
- **原始链接**：https://eprint.iacr.org/2013/450
- **关联算法**：`photon`, `led`, `aes`｜分类：`rebound/lightweight`。
- **严格边界**：PHOTON and LED 6-round limited-birthday rebound model and concrete LED inbound pair verification.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Formalizes multiple limited-birthday rebound distinguishers and applies Super-Sbox inbound matching to reduced-round PHOTON, LED, and AES permutations.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch18.py::repro_jean2013rebound_photon`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.065s`（命令：`symagent repro-paper jean2013rebound-photon`）。
- **实测核心指标**：
  - `photon_rebound_total_rounds`: `6`
  - `led_rebound_total_rounds`: `6`
  - `led_concrete_inbound_ok`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper jean2013rebound-photon
symagent repro-paper jean2013rebound-photon --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch18.py`、`src/symagent/analysis/paper_repro_suite.py`

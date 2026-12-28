---
name: paper-naya-plasencia2011generic-rebound
description: "Paper reproduction playbook for María Naya-Plasencia (2011, naya-plasencia2011generic-rebound) - How to Improve Rebound Attacks"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, SKINNY, LED, rebound-super-sbox, naya-plasencia2011generic-rebound]
---

# 论文复现指南：How to Improve Rebound Attacks（2011）

## 1. 论文信息与边界声明
- **论文**：María Naya-Plasencia, *"How to Improve Rebound Attacks"*（CRYPTO 2011 (LNCS 6841, pp. 188-205)，2011；库内 slug `naya-plasencia2011generic-rebound`）。
- **原始链接**：https://doi.org/10.1007/978-3-642-22792-9_11
- **关联算法**：`aes`, `skinny`, `led`｜分类：`rebound/super-sbox`。
- **严格边界**：Multi-cipher concrete rebound inbound starting-pair solver verified simultaneously on AES, SKINNY, and LED.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Introduces generalized list-merging and degree-of-freedom exploitation for multi-round rebound inbound phases, systematically reducing time and memory across AES-like permutations.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch18.py::repro_naya_plasencia2011generic_rebound`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.011s`（命令：`symagent repro-paper naya-plasencia2011generic-rebound`）。
- **实测核心指标**：
  - `aes_rebound_verified`: `True`
  - `skinny_inbound_verified`: `True`
  - `led_inbound_verified`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper naya-plasencia2011generic-rebound
symagent repro-paper naya-plasencia2011generic-rebound --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch18.py`、`src/symagent/analysis/paper_repro_suite.py`

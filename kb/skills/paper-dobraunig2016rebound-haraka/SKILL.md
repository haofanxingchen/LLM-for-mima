---
name: paper-dobraunig2016rebound-haraka
description: "Paper reproduction playbook for Christoph Dobraunig, Maria Eichlseder, Florian Mendel (2016, dobraunig2016rebound-haraka) - Cryptanalysis of Haraka"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, HARAKA, AES, rebound-post-quantum, dobraunig2016rebound-haraka]
---

# 论文复现指南：Cryptanalysis of Haraka（2016）

## 1. 论文信息与边界声明
- **论文**：Christoph Dobraunig, Maria Eichlseder, Florian Mendel, *"Cryptanalysis of Haraka"*（IACR ToSC 2016(2), pp. 253-269，2016；库内 slug `dobraunig2016rebound-haraka`）。
- **原始链接**：https://tosc.iacr.org/index.php/ToSC/article/view/573
- **关联算法**：`haraka`, `aes`｜分类：`rebound/post-quantum`。
- **严格边界**：Haraka-256 digest check + 4-round rebound model and concrete AES-round inbound starting pair.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Applies AES-based rebound and Super-Sbox cryptanalysis to the post-quantum short-input hash Haraka v1/v2, demonstrating preimage and collision bounds on Haraka-256 and Haraka-512.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch18.py::repro_dobraunig2016rebound_haraka`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper dobraunig2016rebound-haraka`）。
- **实测核心指标**：
  - `haraka256_digest_len`: `32`
  - `rebound_dof_bits`: `None`
  - `rebound_verified`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper dobraunig2016rebound-haraka
symagent repro-paper dobraunig2016rebound-haraka --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch18.py`、`src/symagent/analysis/paper_repro_suite.py`

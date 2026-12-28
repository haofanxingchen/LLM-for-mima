---
name: paper-jonsson2002ccm
description: "Paper reproduction playbook for Jakob Jonsson (2002, jonsson2002ccm) - On the Security of CTR + CBC-MAC"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES-CCM, AES, 1.1-K, jonsson2002ccm]
---

# 论文复现指南：On the Security of CTR + CBC-MAC（2002）

## 1. 论文信息与边界声明
- **论文**：Jakob Jonsson, *"On the Security of CTR + CBC-MAC"*（SAC 2002, LNCS 2595, pp. 76-93，2002；库内 slug `jonsson2002ccm`）。
- **原始链接**：https://doi.org/10.1007/3-540-36492-7_7
- **关联算法**：`aes-ccm`, `aes`｜分类：`1.1-K`。
- **严格边界**：Verifies RFC 3610 AES-128-CCM Packet Vector #1, tamper rejection, and CTR nonce-reuse XOR leakage.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Provides the concrete IND-CPA and INT-CTXT security proof for Counter with CBC-MAC (AES-CCM, NIST SP 800-38C / RFC 3610), establishing birthday-bound 2^64 block limits under unique nonces.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch19.py::repro_jonsson2002ccm`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper jonsson2002ccm`）。
- **实测核心指标**：
  - `rfc3610_vector1_ok`: `True`
  - `nonce_reuse_plaintext_xor_leaked`: `True`
  - `tag_tamper_rejected`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper jonsson2002ccm
symagent repro-paper jonsson2002ccm --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch19.py`、`src/symagent/analysis/paper_repro_suite.py`

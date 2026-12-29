---
name: paper-saha2022fault-aead-tosc
description: "Paper reproduction playbook for Sayandeep Saha, Mustafa Khairallah, Thomas Peyrin (2022, saha2022fault-aead-tosc) - Exploring Integrity of AEADs with Faults: Definitions and Constructions"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, ASCON, AES-GCM, SM4-OCB, aead-fault-integrity, saha2022fault-aead-tosc]
---

# 论文复现指南：Exploring Integrity of AEADs with Faults: Definitions and Constructions（2022）

## 1. 论文信息与边界声明
- **论文**：Sayandeep Saha, Mustafa Khairallah, Thomas Peyrin, *"Exploring Integrity of AEADs with Faults: Definitions and Constructions"*（IACR ToSC 2022(4)，2022；库内 slug `saha2022fault-aead-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2022.i4.291-324
- **关联算法**：`ascon`, `aes-gcm`, `sm4-ocb`｜分类：`aead-fault-integrity`。
- **严格边界**：对 Ascon-AEAD128 与 SM4-OCB3 注入单比特密文/标签故障，实证 INT-CTXT 完整性拒绝。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Establishes formal integrity security notions (INT-CTXT under fault injection) for authenticated encryption modes and analyzes fault-induced forgery amplification across AEAD designs.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch30.py::_repro_saha2022fault_aead`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.004s`（命令：`symagent repro-paper saha2022fault-aead-tosc`）。
- **实测核心指标**：
  - `verified`: `True`
  - `ascon_aead128_tag_bytes`: `16`
  - `sm4_ocb3_ct_1bit_fault_rejected`: `True`
  - `sm4_ocb3_tag_1bit_fault_rejected`: `True`

## 4. 复现注意事项与易错陷阱
- SM4-128-OCB3（RFC 7253）通过独立 Offset/L_* 与末块分离彻底免疫 CRYPTO 2019 OCB2 伪造攻击，但单密钥下依然严格要求 Nonce 全局唯一。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper saha2022fault-aead-tosc
symagent repro-paper saha2022fault-aead-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch30.py`、`src/symagent/analysis/paper_repro_suite.py`

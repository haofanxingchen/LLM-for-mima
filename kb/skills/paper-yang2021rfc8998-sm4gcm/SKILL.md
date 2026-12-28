---
name: paper-yang2021rfc8998-sm4gcm
description: "Paper reproduction playbook for Paul Yang (2021, yang2021rfc8998-sm4gcm) - ShangMi (SM) Cipher Suites for Transport Layer Security (TLS) Protocol Version 1.3"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SM4-GCM, SM4, 1.3-K, yang2021rfc8998-sm4gcm]
---

# 论文复现指南：ShangMi (SM) Cipher Suites for Transport Layer Security (TLS) Protocol Version 1.3（2021）

## 1. 论文信息与边界声明
- **论文**：Paul Yang, *"ShangMi (SM) Cipher Suites for Transport Layer Security (TLS) Protocol Version 1.3"*（IETF RFC 8998, 2021，2021；库内 slug `yang2021rfc8998-sm4gcm`）。
- **原始链接**：https://www.rfc-editor.org/rfc/rfc8998
- **关联算法**：`sm4-gcm`, `sm4`｜分类：`1.3-K`。
- **严格边界**：Verifies IETF RFC 8998 Appendix A.1 SM4-GCM official tag, roundtrip decryption, and tamper rejection.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Specifies TLS_SM4_GCM_SM3 and TLS_SM4_CCM_SM3 cipher suites for TLS 1.3 with normative Appendix A test vectors for SM4-GCM and SM4-CCM.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch19.py::repro_yang2021rfc8998_sm4gcm`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.002s`（命令：`symagent repro-paper yang2021rfc8998-sm4gcm`）。
- **实测核心指标**：
  - `rfc8998_a1_tag_hex`: `83de3541e4c2b58177e065a9bf7b62ec`
  - `rfc8998_a1_tag_exact`: `True`
  - `decrypt_roundtrip_ok`: `True`
  - `tamper_rejected`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper yang2021rfc8998-sm4gcm
symagent repro-paper yang2021rfc8998-sm4gcm --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch19.py`、`src/symagent/analysis/paper_repro_suite.py`

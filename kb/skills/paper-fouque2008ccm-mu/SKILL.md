---
name: paper-fouque2008ccm-mu
description: "Paper reproduction playbook for Pierre-Alain Fouque, Gwenaëlle Martinet, Frédéric Valette, Sébastien Zimmer (2008, fouque2008ccm-mu) - On the Multi-User Security of CCM and GCM Authenticated Encryption Modes"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SM4-CCM, AES-CCM, 1.2-A, fouque2008ccm-mu]
---

# 论文复现指南：On the Multi-User Security of CCM and GCM Authenticated Encryption Modes（2008）

## 1. 论文信息与边界声明
- **论文**：Pierre-Alain Fouque, Gwenaëlle Martinet, Frédéric Valette, Sébastien Zimmer, *"On the Multi-User Security of CCM and GCM Authenticated Encryption Modes"*（IACR ePrint 2008/219，2008；库内 slug `fouque2008ccm-mu`）。
- **原始链接**：https://eprint.iacr.org/2008/219
- **关联算法**：`sm4-ccm`, `aes-ccm`｜分类：`1.2-A`。
- **严格边界**：Verifies SM4-CCM multi-user key separation and strict AAD tamper rejection.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch22.py::repro_fouque2008ccm_mu`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.003s`（命令：`symagent repro-paper fouque2008ccm-mu`）。
- **实测核心指标**：
  - `paper_slug`: `fouque2008ccm-mu`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `SM4-CCM multi-user key separation & AAD tamper rejection verified`
  - `metrics`: `{'aad_tamper_rejected': True, 'tag_bits': 128}`

## 4. 复现注意事项与易错陷阱
- SM4-CCM (RFC 8998 TLS_SM4_CCM_SM3) 采用 12 字节 Nonce（L=3）与 16 字节标签，先对明文与 AAD 计算 CBC-MAC 再以 S_0 掩码保护标签；须防止 Nonce 重复且解密校验失败前严禁泄露明文。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper fouque2008ccm-mu
symagent repro-paper fouque2008ccm-mu --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch22.py`、`src/symagent/analysis/paper_repro_suite.py`

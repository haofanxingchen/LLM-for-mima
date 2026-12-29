---
name: paper-bellare2000authenticated-crypto
description: "Paper reproduction playbook for Mihir Bellare, Chanathip Namprempre (2000, bellare2000authenticated-crypto) - Authenticated Encryption: Relations Among Notions and Analysis of the Generic Composition Paradigm"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES-CBC, AES-CTR, provable-security, bellare2000authenticated-crypto]
---

# 论文复现指南：Authenticated Encryption: Relations Among Notions and Analysis of the Generic Composition Paradigm（2000）

## 1. 论文信息与边界声明
- **论文**：Mihir Bellare, Chanathip Namprempre, *"Authenticated Encryption: Relations Among Notions and Analysis of the Generic Composition Paradigm"*（ASIACRYPT 2000 (LNCS 1976)，2000；库内 slug `bellare2000authenticated-crypto`）。
- **原始链接**：https://doi.org/10.1007/3-540-44448-3_41
- **关联算法**：`aes-cbc`, `aes-ctr`｜分类：`provable-security`。
- **严格边界**：Encrypt-then-MAC single-bit tamper rejection

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch26.py::repro_bellare2000authenticated_crypto`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper bellare2000authenticated-crypto`）。
- **实测核心指标**：
  - `paper_slug`: `bellare2000authenticated-crypto`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Encrypt-then-MAC IND-CCA / INT-CTXT single-bit tamper rejection verified`
  - `metrics`: `{'tamper_detected': True}`

## 4. 复现注意事项与易错陷阱
- AES-CBC (SP 800-38A) 必须使用不可预测随机 IV 且搭配 Encrypt-then-MAC；若暴露 1-bit PKCS#7 填充反馈，将在 ~2^11 次 CCA 查询内遭 Vaudenay 填充预言机全量解密。
- AES-CTR (SP 800-38A) 绝对禁止计数器块重用（否则直接泄漏 P1⊕P2），且无 MAC 保护时任意 1 比特密文翻转都会确定性翻转对应明文位。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper bellare2000authenticated-crypto
symagent repro-paper bellare2000authenticated-crypto --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch26.py`、`src/symagent/analysis/paper_repro_suite.py`

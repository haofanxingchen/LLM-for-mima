---
name: paper-bellare2006hmac-prf
description: "Paper reproduction playbook for Mihir Bellare (2006, bellare2006hmac-prf) - New Proofs for NMAC and HMAC: Security without Collision-Resistance"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, HMAC-SHA256, SHA256, 1.1-K, bellare2006hmac-prf]
---

# 论文复现指南：New Proofs for NMAC and HMAC: Security without Collision-Resistance（2006）

## 1. 论文信息与边界声明
- **论文**：Mihir Bellare, *"New Proofs for NMAC and HMAC: Security without Collision-Resistance"*（CRYPTO 2006, LNCS 4117, pp. 602-619，2006；库内 slug `bellare2006hmac-prf`）。
- **原始链接**：https://doi.org/10.1007/11818175_36
- **关联算法**：`hmac-sha256`, `sha256`｜分类：`1.1-K`。
- **严格边界**：Verifies RFC 4231 Test Case 6 long-key pre-hashing equivalence in HMAC-SHA-256.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Proves that HMAC remains a secure pseudorandom function (PRF) solely under the assumption that the underlying compression function is a PRF, explaining why HMAC-MD5 and HMAC-SHA-1 survive collision attacks on the raw hash.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch19.py::repro_bellare2006hmac_prf`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper bellare2006hmac-prf`）。
- **实测核心指标**：
  - `rfc4231_tc6_long_key_ok`: `True`
  - `hashed_key_equivalence`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper bellare2006hmac-prf
symagent repro-paper bellare2006hmac-prf --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch19.py`、`src/symagent/analysis/paper_repro_suite.py`

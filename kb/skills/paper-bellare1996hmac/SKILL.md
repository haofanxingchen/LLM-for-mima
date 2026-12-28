---
name: paper-bellare1996hmac
description: "Paper reproduction playbook for Mihir Bellare, Ran Canetti, Hugo Krawczyk (1996, bellare1996hmac) - Keying Hash Functions for Message Authentication"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, HMAC-SHA256, SHA256, 1.1-K, bellare1996hmac]
---

# 论文复现指南：Keying Hash Functions for Message Authentication（1996）

## 1. 论文信息与边界声明
- **论文**：Mihir Bellare, Ran Canetti, Hugo Krawczyk, *"Keying Hash Functions for Message Authentication"*（CRYPTO 1996, LNCS 1109, pp. 1-15，1996；库内 slug `bellare1996hmac`）。
- **原始链接**：https://doi.org/10.1007/3-540-68697-5_1
- **关联算法**：`hmac-sha256`, `sha256`｜分类：`1.1-K`。
- **严格边界**：Verifies RFC 4231 HMAC-SHA-256 vectors and 256-bit ipad/opad domain separation.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Introduces NMAC and HMAC (FIPS 198-1 / RFC 2104), proving unforgeability of nested keyed Merkle-Damgard hashes using ipad (0x36) and opad (0x5c) and preventing length-extension attacks.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch19.py::repro_bellare1996hmac`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper bellare1996hmac`）。
- **实测核心指标**：
  - `rfc4231_tc1_ok`: `True`
  - `rfc4231_tc2_ok`: `True`
  - `ipad_opad_hamming_distance_bits`: `256`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper bellare1996hmac
symagent repro-paper bellare1996hmac --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch19.py`、`src/symagent/analysis/paper_repro_suite.py`

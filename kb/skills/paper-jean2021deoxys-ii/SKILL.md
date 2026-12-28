---
name: paper-jean2021deoxys-ii
description: "Paper reproduction playbook for Jérémy Jean, Ivica Nikolić, Thomas Peyrin, Yannick Seurin (2021, jean2021deoxys-ii) - The Deoxys AEAD Family"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, DEOXYS-II, DEOXYS-BC, aead-caesar, jean2021deoxys-ii]
---

# 论文复现指南：The Deoxys AEAD Family（2021）

## 1. 论文信息与边界声明
- **论文**：Jérémy Jean, Ivica Nikolić, Thomas Peyrin, Yannick Seurin, *"The Deoxys AEAD Family"*（Journal of Cryptology 34(3), Article 31 / CAESAR Winner，2021；库内 slug `jean2021deoxys-ii`）。
- **原始链接**：https://doi.org/10.1007/s00145-021-09397-w
- **关联算法**：`deoxys-ii`, `deoxys-bc`｜分类：`aead/caesar`。
- **严格边界**：Deoxys-II-128-128 SIV-style two-pass nonce-misuse resistance verification (deterministic repeat encryption + full first-block avalanche when only final plaintext byte changes under repeated nonce).

## 2. 论文核心要点
- **核心摘要与技术贡献**：Journal specification and complete security proofs of the Deoxys AEAD family, including Deoxys-II (CAESAR Defense-in-Depth Winner), a two-pass SIV-like nonce-misuse-resistant scheme built on Deoxys-BC.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch15.py::repro_jean2021deoxys_ii`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.013s`（命令：`symagent repro-paper jean2021deoxys-ii`）。
- **实测核心指标**：
  - `roundtrip_ok`: `True`
  - `deterministic_nonce_reuse_ok`: `True`
  - `nonce_reuse_first_block_avalanche_hamming`: `67`
  - `tamper_rejected`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- Deoxys-II-128-128 采用两遍 SIV 风格结构提供 Nonce 误用抗性（重复 Nonce 仅泄露相同消息相等性），不可与单遍 Nonce 尊重型 Deoxys-I 混为一谈。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper jean2021deoxys-ii
symagent repro-paper jean2021deoxys-ii --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch15.py`、`src/symagent/analysis/paper_repro_suite.py`

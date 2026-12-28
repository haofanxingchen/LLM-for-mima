---
name: paper-biryukov2021argon2-rfc9106
description: "Paper reproduction playbook for Alex Biryukov, Daniel Dinu, Dmitry Khovratovich, Simon Josefsson (2021, biryukov2021argon2-rfc9106) - Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications (RFC 9106)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, ARGON2, BLAKE2B, kdf-memory-hard, biryukov2021argon2-rfc9106]
---

# 论文复现指南：Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications (RFC 9106)（2021）

## 1. 论文信息与边界声明
- **论文**：Alex Biryukov, Daniel Dinu, Dmitry Khovratovich, Simon Josefsson, *"Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications (RFC 9106)"*（IETF RFC 9106 (CFRG)，2021；库内 slug `biryukov2021argon2-rfc9106`）。
- **原始链接**：https://datatracker.ietf.org/doc/html/rfc9106
- **关联算法**：`argon2`, `blake2b`｜分类：`kdf-memory-hard`。
- **严格边界**：Exact RFC 9106 §5.3 Argon2id pure-Python verification.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch24.py::repro_biryukov2021argon2_rfc9106`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.036s`（命令：`symagent repro-paper biryukov2021argon2-rfc9106`）。
- **实测核心指标**：
  - `paper_slug`: `biryukov2021argon2-rfc9106`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `IETF RFC 9106 §5.3 official Argon2id vector verified bit-exact`
  - `metrics`: `{'tag': '0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659'}`

## 4. 复现注意事项与易错陷阱
- Argon2 (RFC 9106) 单轮纯数据无关 Argon2i 存在 CCS 2016 时空权衡 O(N^1.767)，实际口令存储必须优先采用多轮 Argon2id（t>=3）并校验 fBlaMka 64 位乘法低 32 位掩码与版本号 0x13。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper biryukov2021argon2-rfc9106
symagent repro-paper biryukov2021argon2-rfc9106 --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch24.py`、`src/symagent/analysis/paper_repro_suite.py`

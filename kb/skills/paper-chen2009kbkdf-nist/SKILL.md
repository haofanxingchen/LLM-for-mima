---
name: paper-chen2009kbkdf-nist
description: "Paper reproduction playbook for Lily Chen (2009, chen2009kbkdf-nist) - Recommendation for Key Derivation Using Pseudorandom Functions: Counter, Feedback, and Pipeline Modes"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, KBKDF-CTR, KBKDF-CMAC, kdf-prf, chen2009kbkdf-nist]
---

# 论文复现指南：Recommendation for Key Derivation Using Pseudorandom Functions: Counter, Feedback, and Pipeline Modes（2009）

## 1. 论文信息与边界声明
- **论文**：Lily Chen, *"Recommendation for Key Derivation Using Pseudorandom Functions: Counter, Feedback, and Pipeline Modes"*（NIST Special Publication 800-108 (2009)，2009；库内 slug `chen2009kbkdf-nist`）。
- **原始链接**：https://doi.org/10.6028/NIST.SP.800-108
- **关联算法**：`kbkdf-ctr`, `kbkdf-cmac`｜分类：`kdf-prf`。
- **严格边界**：Bit-exact SP 800-108 Counter AES-CMAC vs cryptography.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch25.py::repro_chen2009kbkdf_nist`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper chen2009kbkdf-nist`）。
- **实测核心指标**：
  - `paper_slug`: `chen2009kbkdf-nist`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `NIST SP 800-108 Counter-Mode AES-CMAC matches cryptography bit-exact`
  - `metrics`: `{'derived_prefix': 'db4521abecc9a6c7'}`

## 4. 复现注意事项与易错陷阱
- NIST SP 800-108 Rev.1 Counter-Mode HMAC-SHA-256 必须以 0x00 明确分隔 Label 与 Context 并附大端比特长 [L]_32，防止变长标签拼接歧义。
- NIST SP 800-108 AES-CMAC KBKDF 受限于 128-bit 分组 CBC-MAC 生日界 2^64 块，且每块仅输出 16 字节，长输出密钥派生时需确保计数器编码不溢出。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper chen2009kbkdf-nist
symagent repro-paper chen2009kbkdf-nist --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch25.py`、`src/symagent/analysis/paper_repro_suite.py`

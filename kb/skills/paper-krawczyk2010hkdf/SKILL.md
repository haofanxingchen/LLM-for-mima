---
name: paper-krawczyk2010hkdf
description: "Paper reproduction playbook for Hugo Krawczyk (2010, krawczyk2010hkdf) - Cryptographic Extraction and Key Derivation: The HKDF Scheme"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, HKDF-SHA256, HMAC-SHA256, 1.3-K, krawczyk2010hkdf]
---

# 论文复现指南：Cryptographic Extraction and Key Derivation: The HKDF Scheme（2010）

## 1. 论文信息与边界声明
- **论文**：Hugo Krawczyk, *"Cryptographic Extraction and Key Derivation: The HKDF Scheme"*（CRYPTO 2010 / IETF RFC 5869，2010；库内 slug `krawczyk2010hkdf`）。
- **原始链接**：https://eprint.iacr.org/2010/264
- **关联算法**：`hkdf-sha256`, `hmac-sha256`｜分类：`1.3-K`。
- **严格边界**：Verifies RFC 5869 Appendix A.1 and A.3 HKDF-SHA-256 test vectors and info-context domain separation.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Establishes the Extract-then-Expand key derivation paradigm instantiated with HMAC (HKDF), providing provable randomness extraction and PRF expansion.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch20.py::repro_krawczyk2010hkdf`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper krawczyk2010hkdf`）。
- **实测核心指标**：
  - `rfc5869_a1_ok`: `True`
  - `rfc5869_a3_ok`: `True`
  - `context_isolated`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- HKDF (RFC 5869) 严格分为 Extract(salt, IKM)->PRK 与 Expand(PRK, info, L)->OKM 两阶段；信息标签 info 必须绑定协议上下文防止跨协议密钥复用，且单次输出上限 255*HashLen。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper krawczyk2010hkdf
symagent repro-paper krawczyk2010hkdf --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch20.py`、`src/symagent/analysis/paper_repro_suite.py`

---
name: paper-krawczyk2010rfc5869-hkdf-sha1
description: "Paper reproduction playbook for Hugo Krawczyk, Pasi Eronen (2010, krawczyk2010rfc5869-hkdf-sha1) - HMAC-Based Extract-and-Expand Key Derivation Function (HKDF) and SHA-1 Reference Vectors (RFC 5869)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, HKDF-SHA1, HMAC-SHA1, kdf-mode, krawczyk2010rfc5869-hkdf-sha1]
---

# 论文复现指南：HMAC-Based Extract-and-Expand Key Derivation Function (HKDF) and SHA-1 Reference Vectors (RFC 5869)（2010）

## 1. 论文信息与边界声明
- **论文**：Hugo Krawczyk, Pasi Eronen, *"HMAC-Based Extract-and-Expand Key Derivation Function (HKDF) and SHA-1 Reference Vectors (RFC 5869)"*（IETF RFC 5869 Appendix A.4-A.6，2010；库内 slug `krawczyk2010rfc5869-hkdf-sha1`）。
- **原始链接**：https://datatracker.ietf.org/doc/html/rfc5869#appendix-A.4
- **关联算法**：`hkdf-sha1`, `hmac-sha1`｜分类：`kdf-mode`。
- **严格边界**：RFC 5869 Appendix A.4 & A.6 HKDF-SHA-1 vectors

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch26.py::repro_krawczyk2010rfc5869_hkdf_sha1`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper krawczyk2010rfc5869-hkdf-sha1`）。
- **实测核心指标**：
  - `paper_slug`: `krawczyk2010rfc5869-hkdf-sha1`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `RFC 5869 Appendix A.4 & A.6 HKDF-SHA-1 vectors verified bit-exact`
  - `metrics`: `{'a6_prefix': '0ac1af7002b3d761'}`

## 4. 复现注意事项与易错陷阱
- HKDF-SHA-1 (RFC 5869 A.4–A.6) 空盐值须补零至 20 字节；尽管 HMAC-SHA-1 仍保弱 PRF 归约，现代协议应优先迁移至 HKDF-SHA-256/384 或 HKDF-SM3。
- HMAC-SHA-1 (RFC 2202) 块长 B=64 字节；长度超过 64 字节的密钥先经 SHA-1 哈希至 20 字节，故任意超长密钥 K 与其摘要 SHA-1(K) 构成等价密钥类，但单密钥模型仍保 PRF 安全界。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper krawczyk2010rfc5869-hkdf-sha1
symagent repro-paper krawczyk2010rfc5869-hkdf-sha1 --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch26.py`、`src/symagent/analysis/paper_repro_suite.py`

---
name: paper-krawczyk1997rfc2104-hmac
description: "Paper reproduction playbook for Hugo Krawczyk, Mihir Bellare, Ran Canetti (1997, krawczyk1997rfc2104-hmac) - HMAC: Keyed-Hashing for Message Authentication (RFC 2104 & RFC 2202 Test Cases)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, HMAC-SHA1, 1.3-K, krawczyk1997rfc2104-hmac]
---

# 论文复现指南：HMAC: Keyed-Hashing for Message Authentication (RFC 2104 & RFC 2202 Test Cases)（1997）

## 1. 论文信息与边界声明
- **论文**：Hugo Krawczyk, Mihir Bellare, Ran Canetti, *"HMAC: Keyed-Hashing for Message Authentication (RFC 2104 & RFC 2202 Test Cases)"*（IETF RFC 2104 / RFC 2202，1997；库内 slug `krawczyk1997rfc2104-hmac`）。
- **原始链接**：https://datatracker.ietf.org/doc/html/rfc2104
- **关联算法**：`hmac-sha1`｜分类：`1.3-K`。
- **严格边界**：Verifies RFC 2202 HMAC-SHA-1 TC1, TC2, and TC6 (>64B hashed key) bit-for-bit against stdlib hmac.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Standardizes the HMAC construction and publishes authoritative test vectors for HMAC-MD5 and HMAC-SHA-1.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch21.py::repro_krawczyk1997rfc2104_hmac`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper krawczyk1997rfc2104-hmac`）。
- **实测核心指标**：
  - `tc1_ok`: `True`
  - `tc2_ok`: `True`
  - `tc6_longkey_ok`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- HMAC-SHA-1 (RFC 2202) 块长 B=64 字节；长度超过 64 字节的密钥先经 SHA-1 哈希至 20 字节，故任意超长密钥 K 与其摘要 SHA-1(K) 构成等价密钥类，但单密钥模型仍保 PRF 安全界。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper krawczyk1997rfc2104-hmac
symagent repro-paper krawczyk1997rfc2104-hmac --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch21.py`、`src/symagent/analysis/paper_repro_suite.py`

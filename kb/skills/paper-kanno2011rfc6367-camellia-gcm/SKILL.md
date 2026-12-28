---
name: paper-kanno2011rfc6367-camellia-gcm
description: "Paper reproduction playbook for Satoru Kanno, Masayuki Kanda (2011, kanno2011rfc6367-camellia-gcm) - Addition of the Camellia Cipher Suites to Transport Layer Security (TLS) — Camellia-GCM (RFC 6367)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, CAMELLIA-GCM, CAMELLIA, 1.3-K, kanno2011rfc6367-camellia-gcm]
---

# 论文复现指南：Addition of the Camellia Cipher Suites to Transport Layer Security (TLS) — Camellia-GCM (RFC 6367)（2011）

## 1. 论文信息与边界声明
- **论文**：Satoru Kanno, Masayuki Kanda, *"Addition of the Camellia Cipher Suites to Transport Layer Security (TLS) — Camellia-GCM (RFC 6367)"*（IETF RFC 6367，2011；库内 slug `kanno2011rfc6367-camellia-gcm`）。
- **原始链接**：https://datatracker.ietf.org/doc/html/rfc6367
- **关联算法**：`camellia-gcm`, `camellia`｜分类：`1.3-K`。
- **严格边界**：Verifies RFC 6367 Camellia-128-GCM encryption, decryption, AAD authentication, and 1-bit tamper rejection.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Standardizes TLS Camellia-128-GCM and Camellia-256-GCM authenticated encryption cipher suites combining ISO 18033-3 Camellia with NIST SP 800-38D GCM.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch21.py::repro_kanno2011rfc6367_camellia_gcm`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper kanno2011rfc6367-camellia-gcm`）。
- **实测核心指标**：
  - `roundtrip_ok`: `True`
  - `tamper_rejected`: `True`
  - `tag_hex`: `fbbc748582f18a6f15e1334d8108af3e`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- Camellia-GCM (RFC 6367) 与 ARIA-GCM (RFC 6209) 同样受制于 NIST SP 800-38D GHASH 的 Nonce 唯一性与 2^39-256 比特单消息长度上限，不可在无防重放计数机制下复用 96-bit IV。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper kanno2011rfc6367-camellia-gcm
symagent repro-paper kanno2011rfc6367-camellia-gcm --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch21.py`、`src/symagent/analysis/paper_repro_suite.py`

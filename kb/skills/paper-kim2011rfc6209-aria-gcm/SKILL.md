---
name: paper-kim2011rfc6209-aria-gcm
description: "Paper reproduction playbook for WooHwan Kim, Jungkeun Lee, JungHwan Park, Daesung Kwon (2011, kim2011rfc6209-aria-gcm) - Addition of the ARIA Cipher Suites to Transport Layer Security (TLS) — ARIA-GCM (RFC 6209)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, ARIA-GCM, ARIA, 1.3-K, kim2011rfc6209-aria-gcm]
---

# 论文复现指南：Addition of the ARIA Cipher Suites to Transport Layer Security (TLS) — ARIA-GCM (RFC 6209)（2011）

## 1. 论文信息与边界声明
- **论文**：WooHwan Kim, Jungkeun Lee, JungHwan Park, Daesung Kwon, *"Addition of the ARIA Cipher Suites to Transport Layer Security (TLS) — ARIA-GCM (RFC 6209)"*（IETF RFC 6209，2011；库内 slug `kim2011rfc6209-aria-gcm`）。
- **原始链接**：https://datatracker.ietf.org/doc/html/rfc6209
- **关联算法**：`aria-gcm`, `aria`｜分类：`1.3-K`。
- **严格边界**：Verifies RFC 6209 ARIA-128-GCM encryption, decryption, AAD authentication, and 1-bit tamper rejection.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Standardizes TLS ARIA-128-GCM and ARIA-256-GCM authenticated encryption cipher suites pairing the Korean involutive SPN ARIA with GHASH.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch21.py::repro_kim2011rfc6209_aria_gcm`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.003s`（命令：`symagent repro-paper kim2011rfc6209-aria-gcm`）。
- **实测核心指标**：
  - `roundtrip_ok`: `True`
  - `tamper_rejected`: `True`
  - `tag_hex`: `5747e01c3c1b7ae94ccbb12895721d89`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- ARIA-GCM (RFC 6209) 结合韩国标准 12 轮对合 SPN（BN=8 16×16 矩阵）与 GF(2^128) GHASH，实现时须确保 ARIA 密钥调度 W0..W3 旋转偏移与官方 RFC 5794 逐比特一致。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper kim2011rfc6209-aria-gcm
symagent repro-paper kim2011rfc6209-aria-gcm --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch21.py`、`src/symagent/analysis/paper_repro_suite.py`

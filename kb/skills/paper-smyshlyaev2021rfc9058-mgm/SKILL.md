---
name: paper-smyshlyaev2021rfc9058-mgm
description: "Paper reproduction playbook for Stanislav Smyshlyaev, Evgeny Alekseev, Ekaterina Smyshlyaeva, Vasily Shishkin, Liliya Akhmetzyanova (2021, smyshlyaev2021rfc9058-mgm) - Multilinear Galois Mode (MGM) Authenticated Encryption (IETF RFC 9058 / GOST R 34.13-2018)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, KUZNYECHIK-MGM, KUZNYECHIK, MAGMA, 1.2-A, smyshlyaev2021rfc9058-mgm]
---

# 论文复现指南：Multilinear Galois Mode (MGM) Authenticated Encryption (IETF RFC 9058 / GOST R 34.13-2018)（2021）

## 1. 论文信息与边界声明
- **论文**：Stanislav Smyshlyaev, Evgeny Alekseev, Ekaterina Smyshlyaeva, Vasily Shishkin, Liliya Akhmetzyanova, *"Multilinear Galois Mode (MGM) Authenticated Encryption (IETF RFC 9058 / GOST R 34.13-2018)"*（IETF RFC 9058，2021；库内 slug `smyshlyaev2021rfc9058-mgm`）。
- **原始链接**：https://datatracker.ietf.org/doc/html/rfc9058
- **关联算法**：`kuznyechik-mgm`, `kuznyechik`, `magma`｜分类：`1.2-A`。
- **严格边界**：Verifies RFC 9058 Kuznyechik-MGM multi-block encryption, decryption, and bit-flip tamper rejection.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch22.py::repro_smyshlyaev2021rfc9058_mgm`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.14s`（命令：`symagent repro-paper smyshlyaev2021rfc9058-mgm`）。
- **实测核心指标**：
  - `paper_slug`: `smyshlyaev2021rfc9058-mgm`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `RFC 9058 Kuznyechik-MGM encrypt/decrypt & tamper rejection verified`
  - `metrics`: `{'ct_bytes': 32, 'tamper_rejected': True}`

## 4. 复现注意事项与易错陷阱
- Kuznyechik-MGM (RFC 9058 / GOST R 34.13-2018) 采用非反射 GF(2^128) 多项式乘法（与 AES-GCM 反射位序相反）、右半计数加密（MSB=0）与左半计数动态子密钥 H_i 认证（MSB=1）。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper smyshlyaev2021rfc9058-mgm
symagent repro-paper smyshlyaev2021rfc9058-mgm --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch22.py`、`src/symagent/analysis/paper_repro_suite.py`

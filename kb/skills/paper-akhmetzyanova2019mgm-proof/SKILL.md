---
name: paper-akhmetzyanova2019mgm-proof
description: "Paper reproduction playbook for Liliya Akhmetzyanova, Evgeny Alekseev, Andrey Bozhko, Stanislav Smyshlyaev (2019, akhmetzyanova2019mgm-proof) - Security Proof of Multilinear Galois Mode (MGM) Beyond Static-Subkey GCM Weakness"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, KUZNYECHIK-MGM, KUZNYECHIK, 1.2-A, akhmetzyanova2019mgm-proof]
---

# 论文复现指南：Security Proof of Multilinear Galois Mode (MGM) Beyond Static-Subkey GCM Weakness（2019）

## 1. 论文信息与边界声明
- **论文**：Liliya Akhmetzyanova, Evgeny Alekseev, Andrey Bozhko, Stanislav Smyshlyaev, *"Security Proof of Multilinear Galois Mode (MGM) Beyond Static-Subkey GCM Weakness"*（IACR ePrint 2019/123，2019；库内 slug `akhmetzyanova2019mgm-proof`）。
- **原始链接**：https://eprint.iacr.org/2019/123
- **关联算法**：`kuznyechik-mgm`, `kuznyechik`｜分类：`1.2-A`。
- **严格边界**：Verifies MGM per-block dynamic authentication subkeys H_i = E_K(Z_i) nonce-domain independence.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch22.py::repro_akhmetzyanova2019mgm_proof`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.124s`（命令：`symagent repro-paper akhmetzyanova2019mgm-proof`）。
- **实测核心指标**：
  - `paper_slug`: `akhmetzyanova2019mgm-proof`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `MGM per-block dynamic H_i nonce-domain independence verified`
  - `metrics`: `{'tag_bits': 128, 'distinct_nonce_tags': True}`

## 4. 复现注意事项与易错陷阱
- Kuznyechik-MGM (RFC 9058 / GOST R 34.13-2018) 采用非反射 GF(2^128) 多项式乘法（与 AES-GCM 反射位序相反）、右半计数加密（MSB=0）与左半计数动态子密钥 H_i 认证（MSB=1）。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper akhmetzyanova2019mgm-proof
symagent repro-paper akhmetzyanova2019mgm-proof --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch22.py`、`src/symagent/analysis/paper_repro_suite.py`

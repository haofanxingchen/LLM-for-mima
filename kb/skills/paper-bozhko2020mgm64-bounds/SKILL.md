---
name: paper-bozhko2020mgm64-bounds
description: "Paper reproduction playbook for Andrey Bozhko, Liliya Akhmetzyanova, Evgeny Alekseev, Stanislav Smyshlyaev (2020, bozhko2020mgm64-bounds) - Tight Beyond-Birthday and Multi-User Analysis of 64-Bit Magma-MGM AEAD"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, MAGMA-MGM, KUZNYECHIK-MGM, MAGMA, 1.2-A, bozhko2020mgm64-bounds]
---

# 论文复现指南：Tight Beyond-Birthday and Multi-User Analysis of 64-Bit Magma-MGM AEAD（2020）

## 1. 论文信息与边界声明
- **论文**：Andrey Bozhko, Liliya Akhmetzyanova, Evgeny Alekseev, Stanislav Smyshlyaev, *"Tight Beyond-Birthday and Multi-User Analysis of 64-Bit Magma-MGM AEAD"*（IACR ePrint 2020/955，2020；库内 slug `bozhko2020mgm64-bounds`）。
- **原始链接**：https://eprint.iacr.org/2020/955
- **关联算法**：`magma-mgm`, `kuznyechik-mgm`, `magma`｜分类：`1.2-A`。
- **严格边界**：Verifies RFC 9058 64-bit Magma-MGM dynamic-subkey GF(2^64) authentication and tamper rejection.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch23.py::repro_bozhko2020mgm64_bounds`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.003s`（命令：`symagent repro-paper bozhko2020mgm64-bounds`）。
- **实测核心指标**：
  - `paper_slug`: `bozhko2020mgm64-bounds`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `RFC 9058 64-bit Magma-MGM round-trip & tag tamper rejection verified`
  - `metrics`: `{'tag_bits': 64, 'tamper_rejected': True}`

## 4. 复现注意事项与易错陷阱
- Magma-MGM (RFC 9058 64-bit) 使用非反射 GF(2^64)/(x^64+x^4+x^3+x+1, 0x1B) 乘法、右 32-bit 加密计数与左 32-bit 动态认证子密钥计数，受 64-bit 分组生日界限制单密钥加密量须远小于 2^32 块。
- Kuznyechik-MGM (RFC 9058 / GOST R 34.13-2018) 采用非反射 GF(2^128) 多项式乘法（与 AES-GCM 反射位序相反）、右半计数加密（MSB=0）与左半计数动态子密钥 H_i 认证（MSB=1）。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper bozhko2020mgm64-bounds
symagent repro-paper bozhko2020mgm64-bounds --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch23.py`、`src/symagent/analysis/paper_repro_suite.py`

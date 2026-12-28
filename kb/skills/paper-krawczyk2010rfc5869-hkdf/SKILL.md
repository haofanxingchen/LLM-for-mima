---
name: paper-krawczyk2010rfc5869-hkdf
description: "Paper reproduction playbook for Hugo Krawczyk, Pasi Eronen (2010, krawczyk2010rfc5869-hkdf) - HMAC-Based Extract-and-Expand Key Derivation Function (RFC 5869 HKDF)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, HKDF-SM3, HKDF-SHA256, HKDF-SHA512, kdf-hmac, krawczyk2010rfc5869-hkdf]
---

# 论文复现指南：HMAC-Based Extract-and-Expand Key Derivation Function (RFC 5869 HKDF)（2010）

## 1. 论文信息与边界声明
- **论文**：Hugo Krawczyk, Pasi Eronen, *"HMAC-Based Extract-and-Expand Key Derivation Function (RFC 5869 HKDF)"*（IETF RFC 5869，2010；库内 slug `krawczyk2010rfc5869-hkdf`）。
- **原始链接**：https://datatracker.ietf.org/doc/html/rfc5869
- **关联算法**：`hkdf-sm3`, `hkdf-sha256`, `hkdf-sha512`｜分类：`kdf-hmac`。
- **严格边界**：HKDF-SM3 Extract-and-Expand info domain separation verification.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch24.py::repro_krawczyk2010rfc5869_hkdf`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.004s`（命令：`symagent repro-paper krawczyk2010rfc5869-hkdf`）。
- **实测核心指标**：
  - `paper_slug`: `krawczyk2010rfc5869-hkdf`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `HKDF-SM3 Extract-and-Expand context info domain separation verified`
  - `metrics`: `{'okm1_prefix': '01dd348a816aa3bc'}`

## 4. 复现注意事项与易错陷阱
- HKDF-SM3 (RFC 8998 TLS 1.3 国密套件) 遵循 RFC 5869 两阶段提取与扩展，空盐须零填充至 32B (SM3 摘要长)，info 字段应严格绑定 TLS 1.3 标签防止跨协议密钥混淆。
- HKDF (RFC 5869) 严格分为 Extract(salt, IKM)->PRK 与 Expand(PRK, info, L)->OKM 两阶段；信息标签 info 必须绑定协议上下文防止跨协议密钥复用，且单次输出上限 255*HashLen。
- HKDF-SHA-512 (RFC 5869 / RFC 9180 HPKE) 空盐值须补零至 64 字节（HashLen），Expand 阶段 info 标签应绑定协议上下文与密钥用途以防跨协议密钥混用。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper krawczyk2010rfc5869-hkdf
symagent repro-paper krawczyk2010rfc5869-hkdf --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch24.py`、`src/symagent/analysis/paper_repro_suite.py`

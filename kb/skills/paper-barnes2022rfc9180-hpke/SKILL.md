---
name: paper-barnes2022rfc9180-hpke
description: "Paper reproduction playbook for Richard Barnes, Karthikeyan Bhargavan, Benjamin Lipp, Christopher A. Wood (2022, barnes2022rfc9180-hpke) - Hybrid Public Key Encryption (HPKE, RFC 9180 — HKDF-SHA-512 & AEAD Key Schedule)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, HKDF-SHA512, HKDF-SHA256, AES-GCM, CHACHA20-POLY1305, 1.2-B, barnes2022rfc9180-hpke]
---

# 论文复现指南：Hybrid Public Key Encryption (HPKE, RFC 9180 — HKDF-SHA-512 & AEAD Key Schedule)（2022）

## 1. 论文信息与边界声明
- **论文**：Richard Barnes, Karthikeyan Bhargavan, Benjamin Lipp, Christopher A. Wood, *"Hybrid Public Key Encryption (HPKE, RFC 9180 — HKDF-SHA-512 & AEAD Key Schedule)"*（IETF RFC 9180，2022；库内 slug `barnes2022rfc9180-hpke`）。
- **原始链接**：https://datatracker.ietf.org/doc/html/rfc9180
- **关联算法**：`hkdf-sha512`, `hkdf-sha256`, `aes-gcm`, `chacha20-poly1305`｜分类：`1.2-B`。
- **严格边界**：Verifies RFC 9180 HPKE HKDF-SHA-512 key/base_nonce labeled derivation.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch22.py::repro_barnes2022rfc9180_hpke`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper barnes2022rfc9180-hpke`）。
- **实测核心指标**：
  - `paper_slug`: `barnes2022rfc9180-hpke`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `RFC 9180 HPKE HKDF-SHA-512 key/nonce label separation verified`
  - `metrics`: `{'okm_bytes': 64}`

## 4. 复现注意事项与易错陷阱
- HKDF-SHA-512 (RFC 5869 / RFC 9180 HPKE) 空盐值须补零至 64 字节（HashLen），Expand 阶段 info 标签应绑定协议上下文与密钥用途以防跨协议密钥混用。
- HKDF (RFC 5869) 严格分为 Extract(salt, IKM)->PRK 与 Expand(PRK, info, L)->OKM 两阶段；信息标签 info 必须绑定协议上下文防止跨协议密钥复用，且单次输出上限 255*HashLen。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper barnes2022rfc9180-hpke
symagent repro-paper barnes2022rfc9180-hpke --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch22.py`、`src/symagent/analysis/paper_repro_suite.py`

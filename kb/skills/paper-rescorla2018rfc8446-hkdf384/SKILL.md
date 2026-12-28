---
name: paper-rescorla2018rfc8446-hkdf384
description: "Paper reproduction playbook for Eric Rescorla (2018, rescorla2018rfc8446-hkdf384) - The Transport Layer Security (TLS) Protocol Version 1.3: HKDF-SHA-384 Key Schedule"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, HKDF-SHA384, HKDF-SHA256, AES-GCM, kdf-hmac, rescorla2018rfc8446-hkdf384]
---

# 论文复现指南：The Transport Layer Security (TLS) Protocol Version 1.3: HKDF-SHA-384 Key Schedule（2018）

## 1. 论文信息与边界声明
- **论文**：Eric Rescorla, *"The Transport Layer Security (TLS) Protocol Version 1.3: HKDF-SHA-384 Key Schedule"*（IETF RFC 8446，2018；库内 slug `rescorla2018rfc8446-hkdf384`）。
- **原始链接**：https://datatracker.ietf.org/doc/html/rfc8446
- **关联算法**：`hkdf-sha384`, `hkdf-sha256`, `aes-gcm`｜分类：`kdf-hmac`。
- **严格边界**：Bit-exact RFC 8446 HKDF-SHA-384 vs cryptography.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch25.py::repro_rescorla2018rfc8446_hkdf384`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper rescorla2018rfc8446-hkdf384`）。
- **实测核心指标**：
  - `paper_slug`: `rescorla2018rfc8446-hkdf384`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `RFC 8446 TLS 1.3 HKDF-SHA-384 matches cryptography HKDF bit-exact`
  - `metrics`: `{'okm_prefix': 'c76842adcf25ec4c'}`

## 4. 复现注意事项与易错陷阱
- HKDF-SHA-384 (RFC 8446 TLS 1.3) 空盐值须补零至 48 字节（SHA-384 摘要长），底层 HMAC 块长为 128 字节。
- HKDF (RFC 5869) 严格分为 Extract(salt, IKM)->PRK 与 Expand(PRK, info, L)->OKM 两阶段；信息标签 info 必须绑定协议上下文防止跨协议密钥复用，且单次输出上限 255*HashLen。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper rescorla2018rfc8446-hkdf384
symagent repro-paper rescorla2018rfc8446-hkdf384 --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch25.py`、`src/symagent/analysis/paper_repro_suite.py`

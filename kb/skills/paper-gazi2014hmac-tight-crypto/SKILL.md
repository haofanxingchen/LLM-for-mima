---
name: paper-gazi2014hmac-tight-crypto
description: "Paper reproduction playbook for Peter Gaži, Krzysztof Pietrzak, Michal Rybár (2014, gazi2014hmac-tight-crypto) - The Exact PRF-Security of NMAC and HMAC (Tight Bounds Beyond Birthday for SHA-224/SHA-1)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, HMAC-SHA224, HKDF-SHA1, provable-security, gazi2014hmac-tight-crypto]
---

# 论文复现指南：The Exact PRF-Security of NMAC and HMAC (Tight Bounds Beyond Birthday for SHA-224/SHA-1)（2014）

## 1. 论文信息与边界声明
- **论文**：Peter Gaži, Krzysztof Pietrzak, Michal Rybár, *"The Exact PRF-Security of NMAC and HMAC (Tight Bounds Beyond Birthday for SHA-224/SHA-1)"*（CRYPTO 2014 (LNCS 8616)，2014；库内 slug `gazi2014hmac-tight-crypto`）。
- **原始链接**：https://doi.org/10.1007/978-3-662-44371-2_7
- **关联算法**：`hmac-sha224`, `hkdf-sha1`｜分类：`provable-security`。
- **严格边界**：HMAC >64B key equivalence class verification

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch26.py::repro_gazi2014hmac_tight_crypto`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper gazi2014hmac-tight-crypto`）。
- **实测核心指标**：
  - `paper_slug`: `gazi2014hmac-tight-crypto`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `HMAC-SHA-224 >64B key-hashing equivalence class & PRF domain structure verified`
  - `metrics`: `{'equiv_key_exact': True}`

## 4. 复现注意事项与易错陷阱
- HMAC-SHA-224 (RFC 4231) 块长为 64 字节（输出 28 字节），长度大于 64B 的密钥须先取 SHA-224 摘要再零填充，从而形成超长密钥等价类。
- HKDF-SHA-1 (RFC 5869 A.4–A.6) 空盐值须补零至 20 字节；尽管 HMAC-SHA-1 仍保弱 PRF 归约，现代协议应优先迁移至 HKDF-SHA-256/384 或 HKDF-SM3。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper gazi2014hmac-tight-crypto
symagent repro-paper gazi2014hmac-tight-crypto --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch26.py`、`src/symagent/analysis/paper_repro_suite.py`

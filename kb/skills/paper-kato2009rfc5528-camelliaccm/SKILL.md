---
name: paper-kato2009rfc5528-camelliaccm
description: "Paper reproduction playbook for Akihiro Kato, Masayuki Kanda, Satoru Kanno (2009, kato2009rfc5528-camelliaccm) - Camellia Counter Mode and Camellia Counter with CBC-MAC (Camellia-CCM) Algorithms (RFC 5528)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, CAMELLIA-CCM, CAMELLIA, CAMELLIA-GCM, aead-ccm, kato2009rfc5528-camelliaccm]
---

# 论文复现指南：Camellia Counter Mode and Camellia Counter with CBC-MAC (Camellia-CCM) Algorithms (RFC 5528)（2009）

## 1. 论文信息与边界声明
- **论文**：Akihiro Kato, Masayuki Kanda, Satoru Kanno, *"Camellia Counter Mode and Camellia Counter with CBC-MAC (Camellia-CCM) Algorithms (RFC 5528)"*（IETF RFC 5528，2009；库内 slug `kato2009rfc5528-camelliaccm`）。
- **原始链接**：https://datatracker.ietf.org/doc/html/rfc5528
- **关联算法**：`camellia-ccm`, `camellia`, `camellia-gcm`｜分类：`aead-ccm`。
- **严格边界**：RFC 5528 Camellia-128-CCM seal/open round-trip check.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch25.py::repro_kato2009rfc5528_camelliaccm`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper kato2009rfc5528-camelliaccm`）。
- **实测核心指标**：
  - `paper_slug`: `kato2009rfc5528-camelliaccm`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `RFC 5528 Camellia-128-CCM seal/open round-trip & tag verification passed`
  - `metrics`: `{'tag': '5ecfd82c30015e29ce4ca76558558fdd'}`

## 4. 复现注意事项与易错陷阱
- Camellia-CCM (RFC 5528) 先以 CBC-MAC 认证 B_0/AAD/PT 再用 CTR(0) 掩码保护标签，解密校验标签失败前严禁释放任何明文字节。
- Camellia-GCM (RFC 6367) 与 ARIA-GCM (RFC 6209) 同样受制于 NIST SP 800-38D GHASH 的 Nonce 唯一性与 2^39-256 比特单消息长度上限，不可在无防重放计数机制下复用 96-bit IV。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper kato2009rfc5528-camelliaccm
symagent repro-paper kato2009rfc5528-camelliaccm --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch25.py`、`src/symagent/analysis/paper_repro_suite.py`

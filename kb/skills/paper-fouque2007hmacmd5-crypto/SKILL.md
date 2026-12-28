---
name: paper-fouque2007hmacmd5-crypto
description: "Paper reproduction playbook for Pierre-Alain Fouque, Gaëtan Leurent, Phong Q. Nguyen (2007, fouque2007hmacmd5-crypto) - Full Key-Recovery Attacks on HMAC/NMAC-MD4 and NMAC-MD5"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, HMAC-MD5, MD5, MD4, mac-hmac-cryptanalysis, fouque2007hmacmd5-crypto]
---

# 论文复现指南：Full Key-Recovery Attacks on HMAC/NMAC-MD4 and NMAC-MD5（2007）

## 1. 论文信息与边界声明
- **论文**：Pierre-Alain Fouque, Gaëtan Leurent, Phong Q. Nguyen, *"Full Key-Recovery Attacks on HMAC/NMAC-MD4 and NMAC-MD5"*（CRYPTO 2007 (LNCS 4622)，2007；库内 slug `fouque2007hmacmd5-crypto`）。
- **原始链接**：https://doi.org/10.1007/978-3-540-74143-5_2
- **关联算法**：`hmac-md5`, `md5`, `md4`｜分类：`mac-hmac-cryptanalysis`。
- **严格边界**：Exact RFC 2202 HMAC-MD5 TC1/TC2 & >64B equivalent-key demonstration.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch24.py::repro_fouque2007hmacmd5_crypto`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper fouque2007hmacmd5-crypto`）。
- **实测核心指标**：
  - `paper_slug`: `fouque2007hmacmd5-crypto`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `RFC 2202 HMAC-MD5 TC1/TC2 & >64B equivalent-key property verified bit-exact`
  - `metrics`: `{'tc1': '9294727a3638bb1c13f48ef8158bfc9d', 'equiv_key_verified': True}`

## 4. 复现注意事项与易错陷阱
- HMAC-MD5 (RFC 2202) 块长 64B，超长密钥与 MD5(K) 等价；虽在单密钥下未被直接攻破，但存在 CRYPTO 2007 相关密钥全密钥恢复（2^51），已不推荐用于新系统。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper fouque2007hmacmd5-crypto
symagent repro-paper fouque2007hmacmd5-crypto --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch24.py`、`src/symagent/analysis/paper_repro_suite.py`

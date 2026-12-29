---
name: paper-kato2005rfc4312-camellia-cbc
description: "Paper reproduction playbook for Akihiro Kato, Shiho Moriai, Masayuki Kanda (2005, kato2005rfc4312-camellia-cbc) - The Camellia Cipher Algorithm and Its Use With IPsec (IETF RFC 4312)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, CAMELLIA-CBC, CAMELLIA-CTR, CAMELLIA, mode-standard, kato2005rfc4312-camellia-cbc]
---

# 论文复现指南：The Camellia Cipher Algorithm and Its Use With IPsec (IETF RFC 4312)（2005）

## 1. 论文信息与边界声明
- **论文**：Akihiro Kato, Shiho Moriai, Masayuki Kanda, *"The Camellia Cipher Algorithm and Its Use With IPsec (IETF RFC 4312)"*（IETF RFC 4312，2005；库内 slug `kato2005rfc4312-camellia-cbc`）。
- **原始链接**：https://www.rfc-editor.org/rfc/rfc4312
- **关联算法**：`camellia-cbc`, `camellia-ctr`, `camellia`｜分类：`mode-standard`。
- **严格边界**：与 OpenSSL/cryptography 逐比特交叉核验 RFC 4312 Camellia-128-CBC 及 RFC 5528 Camellia-128-CTR。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Standardizes Camellia-128/192/256-CBC for IPsec ESP/IKE and documents IV unpredictability and block-boundary security requirements.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch27.py::repro_kato2005rfc4312_camellia_cbc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper kato2005rfc4312-camellia-cbc`）。
- **实测核心指标**：
  - `paper_slug`: `kato2005rfc4312-camellia-cbc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `IETF RFC 4312 Camellia-128-CBC (OpenSSL cross-check) & RFC 5528 Camellia-128-CTR verified bit-exact`
  - `metrics`: `{'cbc_hex': 'e2ab7b0645df5aba03a396d6aa95d23d', 'ctr_hex': 'fd5dbbacbe8eb69189d53b2b5ad8103b', 'openssl_exact': True}`

## 4. 复现注意事项与易错陷阱
- RFC 4312 Camellia-128-CBC 必须采用不可预测随机 IV 并搭配 Encrypt-then-MAC，否则同样暴露于 Vaudenay CBC 填充预言机解密风险。
- RFC 5528 Camellia-128-CTR 严禁在同一密钥下复用计数器块（否则直接泄露双明文异或）且须配合 MAC 防单比特密文篡改。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper kato2005rfc4312-camellia-cbc
symagent repro-paper kato2005rfc4312-camellia-cbc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch27.py`、`src/symagent/analysis/paper_repro_suite.py`

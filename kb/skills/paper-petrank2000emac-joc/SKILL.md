---
name: paper-petrank2000emac-joc
description: "Paper reproduction playbook for Erez Petrank, Charles Rackoff (2000, petrank2000emac-joc) - CBC MAC for Real-Time Data Sources (Provable Security of Dual-Key Encrypted CBC-MAC / EMAC)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES-CBC-MAC, AES-CMAC, 1.2-B, petrank2000emac-joc]
---

# 论文复现指南：CBC MAC for Real-Time Data Sources (Provable Security of Dual-Key Encrypted CBC-MAC / EMAC)（2000）

## 1. 论文信息与边界声明
- **论文**：Erez Petrank, Charles Rackoff, *"CBC MAC for Real-Time Data Sources (Provable Security of Dual-Key Encrypted CBC-MAC / EMAC)"*（Journal of Cryptology 13(3)，2000；库内 slug `petrank2000emac-joc`）。
- **原始链接**：https://doi.org/10.1007/s001450010009
- **关联算法**：`aes-cbc-mac`, `aes-cmac`｜分类：`1.2-B`。
- **严格边界**：Verifies dual-key Encrypted CBC-MAC (ECBC-MAC/EMAC) defeats raw CBC-MAC splice forgery.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch23.py::repro_petrank2000emac_joc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper petrank2000emac-joc`）。
- **实测核心指标**：
  - `paper_slug`: `petrank2000emac-joc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Dual-key ECBC-MAC / EMAC completely defeats CBC-MAC length-extension splice`
  - `metrics`: `{'splice_defeated': True}`

## 4. 复现注意事项与易错陷阱
- 原始单密钥 CBC-MAC 仅对定长消息安全，变长消息存在 2 次查询拼接伪造 T(M1||(M2^T(M1)))=T(M2)；变长消息必须使用双密钥末步加密 ECBC-MAC (ISO 9797-1 Alg. 2) 或单密钥 CMAC。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper petrank2000emac-joc
symagent repro-paper petrank2000emac-joc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch23.py`、`src/symagent/analysis/paper_repro_suite.py`

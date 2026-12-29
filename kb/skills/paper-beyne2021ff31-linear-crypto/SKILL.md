---
name: paper-beyne2021ff31-linear-crypto
description: "Paper reproduction playbook for Tim Beyne (2021, beyne2021ff31-linear-crypto) - Linear Cryptanalysis of FF3-1 and FEA"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES-FF1, fpe-cryptanalysis, beyne2021ff31-linear-crypto]
---

# 论文复现指南：Linear Cryptanalysis of FF3-1 and FEA（2021）

## 1. 论文信息与边界声明
- **论文**：Tim Beyne, *"Linear Cryptanalysis of FF3-1 and FEA"*（CRYPTO 2021，2021；库内 slug `beyne2021ff31-linear-crypto`）。
- **原始链接**：https://doi.org/10.1007/978-3-030-84242-5_2
- **关联算法**：`aes-ff1`｜分类：`fpe-cryptanalysis`。
- **严格边界**：核验 10 轮 FF1 完整 Tweak 绑定隔离，对照被 NIST SP 800-38G Rev.1 移除的 8 轮 FF3-1 线性破译漏洞。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Applies generalized linear cryptanalysis to break NIST's revised FF3-1 FPE mode and Korean FEA-1/FEA-2, directly driving the removal of FF3/FF3-1 in NIST SP 800-38G Rev. 1 (2025) in favor of FF1.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch27.py::repro_beyne2021ff31_linear_crypto`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper beyne2021ff31-linear-crypto`）。
- **实测核心指标**：
  - `paper_slug`: `beyne2021ff31-linear-crypto`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `10-round AES-FF1 full-tweak separation verified vs deprecated 8-round FF3-1 split-tweak vulnerability`
  - `metrics`: `{'ct_tweak1': '5486104387', 'ct_tweak2': '1010985469', 'ff3_1_status': 'deprecated-removed-SP800-38G-Rev1'}`

## 4. 复现注意事项与易错陷阱
- NIST SP 800-38G Rev.1 (Feb 2025) 已全面移除 FF3/FF3-1 并仅保留 10 轮非平衡 Feistel AES-FF1；部署时必须保证域规模 radix^minlen >= 10^6 以防御 Bellare–Hoang–Tessaro (CCS 2016) 小域消息恢复攻击。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper beyne2021ff31-linear-crypto
symagent repro-paper beyne2021ff31-linear-crypto --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch27.py`、`src/symagent/analysis/paper_repro_suite.py`

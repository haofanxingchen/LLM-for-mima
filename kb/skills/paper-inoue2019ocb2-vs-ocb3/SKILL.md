---
name: paper-inoue2019ocb2-vs-ocb3
description: "Paper reproduction playbook for Akiko Inoue, Tetsu Iwata, Kazuhiko Minematsu, Bertram Poettering (2019, inoue2019ocb2-vs-ocb3) - Cryptanalysis of OCB2: Attacks on Authenticity and Confidentiality"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, OCB3, AES, aead-mode-cryptanalysis, inoue2019ocb2-vs-ocb3]
---

# 论文复现指南：Cryptanalysis of OCB2: Attacks on Authenticity and Confidentiality（2019）

## 1. 论文信息与边界声明
- **论文**：Akiko Inoue, Tetsu Iwata, Kazuhiko Minematsu, Bertram Poettering, *"Cryptanalysis of OCB2: Attacks on Authenticity and Confidentiality"*（CRYPTO 2019 (LNCS 11692, pp. 3-31, Best Paper)，2019；库内 slug `inoue2019ocb2-vs-ocb3`）。
- **原始链接**：https://eprint.iacr.org/2018/1040
- **关联算法**：`ocb3`, `aes`｜分类：`aead/mode-cryptanalysis`。
- **严格边界**：Live reproduction of Inoue et al. CRYPTO 2019 Best Paper 1-query minimal existential forgery on ISO OCB2 alongside verification that AES-128-OCB3 rejects the identical attack.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Demonstrates devastating O(1)-query existential forgery and plaintext recovery attacks against ISO-standardized OCB2 due to its XEX final-block checksum coupling, while explaining why OCB3 avoids this structural flaw.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch15.py::repro_inoue2019ocb2_vs_ocb3`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.006s`（命令：`symagent repro-paper inoue2019ocb2-vs-ocb3`）。
- **实测核心指标**：
  - `ocb2_minimal_1query_forgery_succeeded`: `True`
  - `ocb3_rejected_same_forgery`: `True`
  - `forged_tag_hex`: `4d602d223b26ef0d5d5ba5bb768633af`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- OCB3 通过独立 Offset/L_* 与最终块分离彻底规避了 CRYPTO 2019 揭示的 OCB2 1 次查询最小块伪造漏洞；复现对照实验时须严格区分 OCB2 (ISO 19772) 与 OCB3 (RFC 7253)。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper inoue2019ocb2-vs-ocb3
symagent repro-paper inoue2019ocb2-vs-ocb3 --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch15.py`、`src/symagent/analysis/paper_repro_suite.py`

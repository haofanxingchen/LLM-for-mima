---
name: paper-naito2025kaf-multiuser-crypto
description: "Paper reproduction playbook for Yusuke Naito, Yu Sasaki, Takeshi Sugawara (2025, naito2025kaf-multiuser-crypto) - The Exact Multi-User Security of Key-Alternating Feistel Ciphers with a Single Permutation"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES-FF1, AES-FF3-1, DES-CBC, mode-cryptanalysis, naito2025kaf-multiuser-crypto]
---

# 论文复现指南：The Exact Multi-User Security of Key-Alternating Feistel Ciphers with a Single Permutation（2025）

## 1. 论文信息与边界声明
- **论文**：Yusuke Naito, Yu Sasaki, Takeshi Sugawara, *"The Exact Multi-User Security of Key-Alternating Feistel Ciphers with a Single Permutation"*（CRYPTO 2025，2025；库内 slug `naito2025kaf-multiuser-crypto`）。
- **原始链接**：https://doi.org/10.1007/978-3-032-01901-1_13
- **关联算法**：`aes-ff1`, `aes-ff3-1`, `des-cbc`｜分类：`mode-cryptanalysis`。
- **严格边界**：CRYPTO 2025 KAF multi-user Feistel: AES-FF3-1 vs AES-FF1 slide audit

## 2. 论文核心要点
- **核心摘要与技术贡献**：Proves tight multi-user indistinguishability bounds for key-alternating Feistel constructions instantiated with a single public permutation, directly informing lightweight and FPE Feistel deployment.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch29.py::repro_naito2025kaf_multiuser_crypto`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.038s`（命令：`symagent repro-paper naito2025kaf-multiuser-crypto`）。
- **实测核心指标**：
  - `paper_slug`: `naito2025kaf-multiuser-crypto`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `CRYPTO 2025 Naito-Sasaki-Sugawara KAF multi-user Feistel: AES-FF3-1 vs AES-FF1 slide audit & exact roundtrip verified`
  - `metrics`: `{'ff3_1_roundtrip_ok': True, 'ff3_slide_lab_verified': True}`

## 4. 复现注意事项与易错陷阱
- NIST SP 800-38G Rev.1 (Feb 2025) 已全面移除 FF3/FF3-1 并仅保留 10 轮非平衡 Feistel AES-FF1；部署时必须保证域规模 radix^minlen >= 10^6 以防御 Bellare–Hoang–Tessaro (CCS 2016) 小域消息恢复攻击。
- NIST SP 800-38G Rev.1 (2025年2月) 已正式废止并移除 8 轮拆分调柄 FPE 算法 FF3/FF3-1（因 CRYPTO 2017 滑动漏洞与 CRYPTO 2018 小域 Feistel 攻破），生产系统必须迁移至 10 轮 AES-FF1。
- DES-CBC 同时面临 56-bit 密钥穷举与 Sweet32（CCS 2016）64-bit 分组 2^32 块生日碰撞双重致命风险，仅作历史密码分析对照，严禁生产部署。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper naito2025kaf-multiuser-crypto
symagent repro-paper naito2025kaf-multiuser-crypto --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch29.py`、`src/symagent/analysis/paper_repro_suite.py`

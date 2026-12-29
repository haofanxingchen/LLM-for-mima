---
name: paper-black2002cycle-fpe
description: "Paper reproduction playbook for John Black, Phillip Rogaway (2002, black2002cycle-fpe) - Ciphers with Arbitrary Finite Domains"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES-FF1, AES, mode-cryptanalysis, black2002cycle-fpe]
---

# 论文复现指南：Ciphers with Arbitrary Finite Domains（2002）

## 1. 论文信息与边界声明
- **论文**：John Black, Phillip Rogaway, *"Ciphers with Arbitrary Finite Domains"*（CT-RSA 2002 (LNCS 2271)，2002；库内 slug `black2002cycle-fpe`）。
- **原始链接**：https://doi.org/10.1007/3-540-45760-7_9
- **关联算法**：`aes-ff1`, `aes`｜分类：`mode-cryptanalysis`。
- **严格边界**：CT-RSA 2002 Black-Rogaway Cycle-Walking FPE bijection over Z_97

## 2. 论文核心要点
- **核心摘要与技术贡献**：Introduces foundational Format-Preserving Encryption constructions—Prefix Cipher, Cycle-Walking, and Generalized Feistel—for enciphering arbitrary finite domains without ciphertext expansion.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch28.py::repro_black2002cycle_fpe`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.061s`（命令：`symagent repro-paper black2002cycle-fpe`）。
- **实测核心指标**：
  - `paper_slug`: `black2002cycle-fpe`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Black-Rogaway (CT-RSA 2002) Cycle-Walking over Z_97 verified 100% bijective with bounded expected steps 128/97`
  - `metrics`: `{'domain_size': 97, 'avg_steps': 1.32, 'bijective': True}`

## 4. 复现注意事项与易错陷阱
- NIST SP 800-38G Rev.1 (Feb 2025) 已全面移除 FF3/FF3-1 并仅保留 10 轮非平衡 Feistel AES-FF1；部署时必须保证域规模 radix^minlen >= 10^6 以防御 Bellare–Hoang–Tessaro (CCS 2016) 小域消息恢复攻击。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper black2002cycle-fpe
symagent repro-paper black2002cycle-fpe --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch28.py`、`src/symagent/analysis/paper_repro_suite.py`

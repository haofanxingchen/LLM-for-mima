---
name: paper-biryukov2000desx-slide
description: "Paper reproduction playbook for Alex Biryukov, David Wagner (2000, biryukov2000desx-slide) - Advanced Slide Attacks and Related-Key Cryptanalysis of Key-Whitened Ciphers (DESX)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, DESX, 1.1-G, biryukov2000desx-slide]
---

# 论文复现指南：Advanced Slide Attacks and Related-Key Cryptanalysis of Key-Whitened Ciphers (DESX)（2000）

## 1. 论文信息与边界声明
- **论文**：Alex Biryukov, David Wagner, *"Advanced Slide Attacks and Related-Key Cryptanalysis of Key-Whitened Ciphers (DESX)"*（EUROCRYPT 2000 / LNCS 1807，2000；库内 slug `biryukov2000desx-slide`）。
- **原始链接**：https://doi.org/10.1007/3-540-45539-6_41
- **关联算法**：`desx`｜分类：`1.1-G`。
- **严格边界**：Verifies exact related-key pre-whitening cancellation P^dP with K1^dK1 in DESX.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Introduces complementation slide and slide-with-a-twist attacks showing how key whitening does not prevent known-plaintext slide attacks on self-similar ciphers and establishing DESX's 2^118 classic bound.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch21.py::repro_biryukov2000desx_slide`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper biryukov2000desx-slide`）。
- **实测核心指标**：
  - `related_key_prewhitening_cancel_exact`: `True`
  - `ct_hex`: `cae1dedb228aec8b`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- DESX (K2 ^ DES_K(P ^ K1)) 虽将经典穷举安全推高至 ~2^118，但存在显著相关密钥预白化抵消性质，且在量子 Q2 叠加态查询下可被 Leander-May (ASIACRYPT 2017) Grover-meets-Simon 以 O(2^28) 攻破。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper biryukov2000desx-slide
symagent repro-paper biryukov2000desx-slide --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch21.py`、`src/symagent/analysis/paper_repro_suite.py`

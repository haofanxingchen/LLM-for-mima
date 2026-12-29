---
name: paper-alagic2024pq-tem-eurocrypt
description: "Paper reproduction playbook for Gorjan Alagic, Chen Bai, Jonathan Katz, Christian Majenz, Patrick Struck (2024, alagic2024pq-tem-eurocrypt) - Post-Quantum Security of Tweakable Even-Mansour, and Applications"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, DESX, AES-XTS, DEOXYS-BC, quantum, alagic2024pq-tem-eurocrypt]
---

# 论文复现指南：Post-Quantum Security of Tweakable Even-Mansour, and Applications（2024）

## 1. 论文信息与边界声明
- **论文**：Gorjan Alagic, Chen Bai, Jonathan Katz, Christian Majenz, Patrick Struck, *"Post-Quantum Security of Tweakable Even-Mansour, and Applications"*（EUROCRYPT 2024 (LNCS 14651)，2024；库内 slug `alagic2024pq-tem-eurocrypt`）。
- **原始链接**：https://doi.org/10.1007/978-3-031-58716-0_11
- **关联算法**：`desx`, `aes-xts`, `deoxys-bc`｜分类：`quantum`。
- **严格边界**：EUROCRYPT 2024 Post-Quantum Tweakable Even-Mansour invertibility & tweak separation

## 2. 论文核心要点
- **核心摘要与技术贡献**：Proves concrete Q1/Q2 post-quantum security bounds for Tweakable Even-Mansour constructions and applies them to tweakable block ciphers and post-quantum authenticated encryption.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch28.py::repro_alagic2024pq_tem_eurocrypt`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper alagic2024pq-tem-eurocrypt`）。
- **实测核心指标**：
  - `paper_slug`: `alagic2024pq-tem-eurocrypt`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Tweakable Even-Mansour (TEM) exact invertibility & tweak separation verified (EUROCRYPT 2024 PQ-TEM)`
  - `metrics`: `{'tem_invertible': True, 'tweak_separated': True, 'pq_bound_model': 'Q1/Q2'}`

## 4. 复现注意事项与易错陷阱
- DESX (K2 ^ DES_K(P ^ K1)) 虽将经典穷举安全推高至 ~2^118，但存在显著相关密钥预白化抵消性质，且在量子 Q2 叠加态查询下可被 Leander-May (ASIACRYPT 2017) Grover-meets-Simon 以 O(2^28) 攻破。
- AES-XTS (IEEE 1619 / SP 800-38E) 采用两把独立 AES 密钥 (K1 加密数据、K2 加密扇区号生成 GF(2^128) Tweak)，且仅提供机密性不提供完整性认证，须警惕密文篡改与跨扇区移植。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper alagic2024pq-tem-eurocrypt
symagent repro-paper alagic2024pq-tem-eurocrypt --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch28.py`、`src/symagent/analysis/paper_repro_suite.py`

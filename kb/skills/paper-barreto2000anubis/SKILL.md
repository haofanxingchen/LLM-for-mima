---
name: paper-barreto2000anubis
description: "Paper reproduction playbook for Paulo S. L. M. Barreto, Vincent Rijmen (2000, barreto2000anubis) - The Anubis Block Cipher (NESSIE Submission)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, ANUBIS, 1.1-K, barreto2000anubis]
---

# 论文复现指南：The Anubis Block Cipher (NESSIE Submission)（2000）

## 1. 论文信息与边界声明
- **论文**：Paulo S. L. M. Barreto, Vincent Rijmen, *"The Anubis Block Cipher (NESSIE Submission)"*（NESSIE First Open Workshop，2000；库内 slug `barreto2000anubis`）。
- **原始链接**：https://www.cosic.esat.kuleuven.be/nessie/workshop/submissions/anubis.zip
- **关联算法**：`anubis`｜分类：`1.1-K`。
- **严格边界**：Verifies Anubis 8-bit involutive P/Q S-box, 4x4 involutive Hadamard MDS (BN=5), and 4-round CP-SAT Wide-Trail bound=25.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Proposes Anubis, a 128-bit full-involutive SPN cipher using a P/Q-structured involutive 8-bit S-box and involutive 4x4 Hadamard MDS matrix had(1,2,4,6).

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch20.py::repro_barreto2000anubis`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.101s`（命令：`symagent repro-paper barreto2000anubis`）。
- **实测核心指标**：
  - `sbox_involutive`: `True`
  - `sbox_du`: `8`
  - `sbox_nl`: `96`
  - `theta_is_mds`: `True`
  - `theta_is_involutive`: `True`
  - `four_round_min_active`: `25`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- Anubis 为 NESSIE 128 位全对合 SPN（8-bit 对合 S 盒 + GF(2^8) 4×4 对合 MDS 矩阵 tau 模 x^8+x^4+x^3+x^2+1）；加解密仅在轮密钥与常量逆序时完全同构。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper barreto2000anubis
symagent repro-paper barreto2000anubis --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch20.py`、`src/symagent/analysis/paper_repro_suite.py`

---
name: paper-grassi2016subspace-eurocrypt
description: "Paper reproduction playbook for Lorenzo Grassi, Christian Rechberger, Sondre Rønjom (2016, grassi2016subspace-eurocrypt) - Subspace Trail Cryptanalysis and Its Applications to AES"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, LED, ANUBIS, subspace-trail, grassi2016subspace-eurocrypt]
---

# 论文复现指南：Subspace Trail Cryptanalysis and Its Applications to AES（2016）

## 1. 论文信息与边界声明
- **论文**：Lorenzo Grassi, Christian Rechberger, Sondre Rønjom, *"Subspace Trail Cryptanalysis and Its Applications to AES"*（IACR ToSC 2016(2)，2016；库内 slug `grassi2016subspace-eurocrypt`）。
- **原始链接**：https://tosc.iacr.org/index.php/ToSC/article/view/571
- **关联算法**：`aes`, `led`, `anubis`｜分类：`subspace-trail`。
- **严格边界**：Live AES-128 subspace trail D_0->C_0->3r balanced 16/16 bytes.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch25.py::repro_grassi2016subspace_eurocrypt`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.01s`（命令：`symagent repro-paper grassi2016subspace-eurocrypt`）。
- **实测核心指标**：
  - `paper_slug`: `grassi2016subspace-eurocrypt`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Live AES-128 subspace trail D_0->C_0 (12 const bytes) -> 3r 16/16 balanced zero-sum verified`
  - `metrics`: `{'r1_const': 12, 'r3_bal': 16}`

## 4. 复现注意事项与易错陷阱
- Anubis 为 NESSIE 128 位全对合 SPN（8-bit 对合 S 盒 + GF(2^8) 4×4 对合 MDS 矩阵 tau 模 x^8+x^4+x^3+x^2+1）；加解密仅在轮密钥与常量逆序时完全同构。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper grassi2016subspace-eurocrypt
symagent repro-paper grassi2016subspace-eurocrypt --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch25.py`、`src/symagent/analysis/paper_repro_suite.py`

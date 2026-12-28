---
name: paper-daemen2001wide-trail
description: "Paper reproduction playbook for Joan Daemen, Vincent Rijmen (2001, daemen2001wide-trail) - The Wide Trail Design Strategy (Provable Multi-Round Active S-Box Lower Bounds)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, ANUBIS, 1.1-K, daemen2001wide-trail]
---

# 论文复现指南：The Wide Trail Design Strategy (Provable Multi-Round Active S-Box Lower Bounds)（2001）

## 1. 论文信息与边界声明
- **论文**：Joan Daemen, Vincent Rijmen, *"The Wide Trail Design Strategy (Provable Multi-Round Active S-Box Lower Bounds)"*（IMA Cryptography and Coding 2001 / LNCS 2260，2001；库内 slug `daemen2001wide-trail`）。
- **原始链接**：https://doi.org/10.1007/3-540-45325-3_20
- **关联算法**：`aes`, `anubis`｜分类：`1.1-K`。
- **严格边界**：Live CP-SAT Wide-Trail proof verifying optimal 4-round minimum 25 active S-boxes for AES and Anubis MDS diffusion layers.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Formalizes the Wide Trail Design Strategy proving that any 4-round trail of a ShiftRows + MDS(BN=5) SPN activates at least 25 S-boxes.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch21.py::repro_daemen2001wide_trail`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.076s`（命令：`symagent repro-paper daemen2001wide-trail`）。
- **实测核心指标**：
  - `aes_4r_min_active`: `25`
  - `anubis_4r_min_active`: `25`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- Anubis 为 NESSIE 128 位全对合 SPN（8-bit 对合 S 盒 + GF(2^8) 4×4 对合 MDS 矩阵 tau 模 x^8+x^4+x^3+x^2+1）；加解密仅在轮密钥与常量逆序时完全同构。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper daemen2001wide-trail
symagent repro-paper daemen2001wide-trail --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch21.py`、`src/symagent/analysis/paper_repro_suite.py`

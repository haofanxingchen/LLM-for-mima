---
name: paper-boeuf2023monomial-subspace-tosc
description: "Paper reproduction playbook for Aurélien Boeuf, Anne Canteaut, Léo Perrin (2023, boeuf2023monomial-subspace-tosc) - Propagation of Subspaces in Primitives with Monomial Sboxes: Applications to Rescue and Variants of the AES"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, RESCUE, RESCUE-PRIME, subspace-trail, boeuf2023monomial-subspace-tosc]
---

# 论文复现指南：Propagation of Subspaces in Primitives with Monomial Sboxes: Applications to Rescue and Variants of the AES（2023）

## 1. 论文信息与边界声明
- **论文**：Aurélien Boeuf, Anne Canteaut, Léo Perrin, *"Propagation of Subspaces in Primitives with Monomial Sboxes: Applications to Rescue and Variants of the AES"*（IACR ToSC 2023(4)，2023；库内 slug `boeuf2023monomial-subspace-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2023.i4.270-298
- **关联算法**：`aes`, `rescue`, `rescue-prime`｜分类：`subspace-trail`。
- **严格边界**：在 GF(2^8) 上精确枚举 16 元子域 GF(2^4)，实证逆幂盒保持子域封闭而 AES 仿射层彻底破坏该子空间。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Characterizes exact subspace-trail propagation through power-map S-boxes x^d over finite fields, establishing tight resistance criteria for Rescue and AES-like ciphers.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch31.py::_repro_boeuf2023monomial_subspace`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.004s`（命令：`symagent repro-paper boeuf2023monomial-subspace-tosc`）。
- **实测核心指标**：
  - `verified`: `True`
  - `gf16_subfield_size`: `16`
  - `monomial_inv_preserves_subfield`: `True`
  - `aes_affine_destroys_subfield`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper boeuf2023monomial-subspace-tosc
symagent repro-paper boeuf2023monomial-subspace-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch31.py`、`src/symagent/analysis/paper_repro_suite.py`

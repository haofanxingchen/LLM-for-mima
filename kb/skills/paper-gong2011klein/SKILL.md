---
name: paper-gong2011klein
description: "Paper reproduction playbook for Zheng Gong, Svetla Nikova, Yee Wei Law (2011, gong2011klein) - KLEIN: A New Family of Lightweight Block Ciphers"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, KLEIN, lightweight-spn-design, gong2011klein]
---

# 论文复现指南：KLEIN: A New Family of Lightweight Block Ciphers（2011）

## 1. 论文信息与边界声明
- **论文**：Zheng Gong, Svetla Nikova, Yee Wei Law, *"KLEIN: A New Family of Lightweight Block Ciphers"*（RFIDSec 2011 (LNCS 7055, pp. 1-18)，2011；库内 slug `gong2011klein`）。
- **原始链接**：https://doi.org/10.1007/978-3-642-25286-0_1
- **关联算法**：`klein`｜分类：`lightweight-spn/design`。
- **严格边界**：KLEIN-64 official RFIDSec 2011 KAT (cdc0b51f14722bbe), involutive S-box audit, and 2-round CP-SAT differential trail bound.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Introduces the KLEIN-64/80/96 family of lightweight 64-bit SPN block ciphers combining a 4-bit involutive S-box with AES-style GF(2^8) MixNibbles diffusion and a Feistel key schedule.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch17.py::repro_gong2011klein`（确定性实时计算与自动断言核验）。
- **实测耗时**：`1.145s`（命令：`symagent repro-paper gong2011klein`）。
- **实测核心指标**：
  - `official_klein64_kat_match`: `True`
  - `sbox_involution`: `True`
  - `sbox_du`: `4`
  - `klein64_2r_diff_prob_log2`: `-10.0`
  - `klein64_2r_active_sboxes`: `5`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- KLEIN-64/80/96 采用 4-bit 对合 S 盒与 AES 同源 MixNibbles（GF(2^8) 上 2×2 MDS 矩阵），且密钥调度每轮对半交换并 Feistel 异或轮常量。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper gong2011klein
symagent repro-paper gong2011klein --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch17.py`、`src/symagent/analysis/paper_repro_suite.py`

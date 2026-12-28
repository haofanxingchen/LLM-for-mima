---
name: paper-muller2004md2-preimage
description: "Paper reproduction playbook for Frédéric Muller (2004, muller2004md2-preimage) - The MD2 Hash Function Is Not One-Way"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, MD2, 1.1-J, muller2004md2-preimage]
---

# 论文复现指南：The MD2 Hash Function Is Not One-Way（2004）

## 1. 论文信息与边界声明
- **论文**：Frédéric Muller, *"The MD2 Hash Function Is Not One-Way"*（ASIACRYPT 2004, LNCS 3329, pp. 214-229，2004；库内 slug `muller2004md2-preimage`）。
- **原始链接**：https://doi.org/10.1007/978-3-540-30539-2_16
- **关联算法**：`md2`｜分类：`1.1-J`。
- **严格边界**：Verifies RFC 1319 MD2 official KATs and demonstrates exact 1-round byte-feedback inversion.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Breaks the preimage resistance of the full 18-round MD2 hash function (RFC 1319) in 2^104 compression-function evaluations using a meet-in-the-middle inversion exploiting the byte-by-byte feedback structure.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch19.py::repro_muller2004md2_preimage`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper muller2004md2-preimage`）。
- **实测核心指标**：
  - `rfc1319_kats_ok`: `True`
  - `single_round_byte_feedback_invertible`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper muller2004md2-preimage
symagent repro-paper muller2004md2-preimage --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch19.py`、`src/symagent/analysis/paper_repro_suite.py`

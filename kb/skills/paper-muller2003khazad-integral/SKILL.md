---
name: paper-muller2003khazad-integral
description: "Paper reproduction playbook for Frédéric Muller (2003, muller2003khazad-integral) - A New Attack Against Khazad"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, KHAZAD, integral-spn, muller2003khazad-integral]
---

# 论文复现指南：A New Attack Against Khazad（2003）

## 1. 论文信息与边界声明
- **论文**：Frédéric Muller, *"A New Attack Against Khazad"*（ASIACRYPT 2003 (LNCS 2894, pp. 347-358)，2003；库内 slug `muller2003khazad-integral`）。
- **原始链接**：https://doi.org/10.1007/978-3-540-40061-5_22
- **关联算法**：`khazad`｜分类：`integral/spn`。
- **严格边界**：Live 256-plaintext Lambda-set Square/integral balance proof on 2-round KHAZAD vs loss of single-byte balance at 3 rounds.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Demonstrates a 5/8-round single-key integral/collision key-recovery attack against KHAZAD (T=2^91, D=2^64), confirming full 8-round KHAZAD retains strong security margin.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch17.py::repro_muller2003khazad_integral`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.078s`（命令：`symagent repro-paper muller2003khazad-integral`）。
- **实测核心指标**：
  - `khazad_2r_256_lambda_set_balanced`: `True`
  - `khazad_3r_single_byte_unbalanced`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- KHAZAD 为 8 轮全对合 64 位 SPN（P/Q 复合 8-bit 对合 S 盒 + GF(2^8) 对合 8×8 MDS），其对合性使加解密仅在轮常量顺序上相反。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper muller2003khazad-integral
symagent repro-paper muller2003khazad-integral --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch17.py`、`src/symagent/analysis/paper_repro_suite.py`

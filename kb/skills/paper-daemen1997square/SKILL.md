---
name: paper-daemen1997square
description: "Paper reproduction playbook for Joan Daemen, Lars R. Knudsen, Vincent Rijmen (1997, daemen1997square) - The Block Cipher Square"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, KHAZAD, integral-landmark, daemen1997square]
---

# 论文复现指南：The Block Cipher Square（1997）

## 1. 论文信息与边界声明
- **论文**：Joan Daemen, Lars R. Knudsen, Vincent Rijmen, *"The Block Cipher Square"*（FSE 1997 (LNCS 1267, pp. 149-165)，1997；库内 slug `daemen1997square`）。
- **原始链接**：https://doi.org/10.1007/BFb0052343
- **关联算法**：`aes`, `khazad`｜分类：`integral/landmark`。
- **严格边界**：Live 256-plaintext Lambda-set Square attack proof confirming all 128 output bits balance to 0^128 after 3-round AES.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Introduces the AES predecessor Square and discovers the dedicated Square (Lambda-set) attack, founding modern Integral Cryptanalysis on byte-oriented SPN ciphers.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch18.py::repro_daemen1997square`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.006s`（命令：`symagent repro-paper daemen1997square`）。
- **实测核心指标**：
  - `aes_3r_lambda_set_256_all_128bits_balanced`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- KHAZAD 为 8 轮全对合 64 位 SPN（P/Q 复合 8-bit 对合 S 盒 + GF(2^8) 对合 8×8 MDS），其对合性使加解密仅在轮常量顺序上相反。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper daemen1997square
symagent repro-paper daemen1997square --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch18.py`、`src/symagent/analysis/paper_repro_suite.py`

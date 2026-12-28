---
name: paper-matsui1997misty1
description: "Paper reproduction playbook for Mitsuru Matsui (1997, matsui1997misty1) - New Block Encryption Algorithm MISTY"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, MISTY1, block-cipher-feistel, matsui1997misty1]
---

# 论文复现指南：New Block Encryption Algorithm MISTY（1997）

## 1. 论文信息与边界声明
- **论文**：Mitsuru Matsui, *"New Block Encryption Algorithm MISTY"*（FSE 1997 (LNCS 1267, pp. 54-68) / IETF RFC 2994，1997；库内 slug `matsui1997misty1`）。
- **原始链接**：https://datatracker.ietf.org/doc/html/rfc2994
- **关联算法**：`misty1`｜分类：`block-cipher/feistel`。
- **严格边界**：MISTY1 RFC 2994 Appendix A official KATs + exact APN (DU=2) proof for 7-bit S7 and sampled DU=2 check for 9-bit S9.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Introduces the nested-Feistel block cipher MISTY1 featuring provably differential/linear-resistant 7-bit S7 and 9-bit S9 APN S-boxes inside FI/FO functions and key-dependent FL layers (standardized as RFC 2994 and ISO/IEC 18033-3).

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch16.py::repro_matsui1997misty1`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.005s`（命令：`symagent repro-paper matsui1997misty1`）。
- **实测核心指标**：
  - `rfc2994_block1_match`: `True`
  - `rfc2994_block2_match`: `True`
  - `s7_exact_du_apn`: `2`
  - `s9_sampled_du_apn`: `2`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- MISTY1 奇偶轮分别含/不含 FL 层，且 FO/FI 内部使用不对称 7-bit S7 与 9-bit S9 盒；Todo CRYPTO 2015 全轮积分攻破依赖高阶划分性质（division property）而非经典饱和特征。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper matsui1997misty1
symagent repro-paper matsui1997misty1 --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch16.py`、`src/symagent/analysis/paper_repro_suite.py`

---
name: paper-leander2021speedy
description: "Paper reproduction playbook for Gregor Leander, Thorben Moos, Amir Moradi, Shahram Rasoolzadeh (2021, leander2021speedy) - The SPEEDY Family of Block Ciphers: Engineering an Ultra Low-Latency Cipher from Gate Level"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SPEEDY, 1.1-K, leander2021speedy]
---

# 论文复现指南：The SPEEDY Family of Block Ciphers: Engineering an Ultra Low-Latency Cipher from Gate Level（2021）

## 1. 论文信息与边界声明
- **论文**：Gregor Leander, Thorben Moos, Amir Moradi, Shahram Rasoolzadeh, *"The SPEEDY Family of Block Ciphers: Engineering an Ultra Low-Latency Cipher from Gate Level"*（IACR TCHES 2021，2021；库内 slug `leander2021speedy`）。
- **原始链接**：https://tches.iacr.org/index.php/TCHES/article/view/9069
- **关联算法**：`speedy`｜分类：`1.1-K`。
- **严格边界**：Verifies SPEEDY-6-192 6-bit S-box bijectivity, weight-7 GF(2) MixColumns exact inverse, and 192-bit roundtrip.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Co-designs the 192-bit ultra-low-latency block cipher family SPEEDY directly at CMOS gate level with a 6-bit 2-level NAND-tree S-box and weight-7 cyclic MixColumns.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch20.py::repro_leander2021speedy`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.002s`（命令：`symagent repro-paper leander2021speedy`）。
- **实测核心指标**：
  - `sbox6_bijective`: `True`
  - `mc_weight`: `7`
  - `mc_inv_weight`: `19`
  - `roundtrip_ok`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- SPEEDY-6-192 (TCHES 2021) 为 192 位超低延迟分组密码（6-bit S 盒 + 权重 7 循环 MixColumns），每轮执行两次 SB+SC 仅一次 MC，逆 MixColumns 权重更高导致解密延迟显著大于加密。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper leander2021speedy
symagent repro-paper leander2021speedy --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch20.py`、`src/symagent/analysis/paper_repro_suite.py`

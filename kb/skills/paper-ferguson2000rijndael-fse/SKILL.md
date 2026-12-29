---
name: paper-ferguson2000rijndael-fse
description: "Paper reproduction playbook for Niels Ferguson, John Kelsey, Stefan Lucks, Bruce Schneier, Mike Stay, David Wagner, Doug Whiting (2000, ferguson2000rijndael-fse) - Improved Cryptanalysis of Rijndael"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, RIJNDAEL-256, AES, integral, ferguson2000rijndael-fse]
---

# 论文复现指南：Improved Cryptanalysis of Rijndael（2000）

## 1. 论文信息与边界声明
- **论文**：Niels Ferguson, John Kelsey, Stefan Lucks, Bruce Schneier, Mike Stay, David Wagner, Doug Whiting, *"Improved Cryptanalysis of Rijndael"*（FSE 2000，2000；库内 slug `ferguson2000rijndael-fse`）。
- **原始链接**：https://doi.org/10.1007/3-540-44706-7_15
- **关联算法**：`rijndael-256`, `aes`｜分类：`integral`。
- **严格边界**：FSE 2000 Rijndael-256 invertibility & 3r AES Square integral balance

## 2. 论文核心要点
- **核心摘要与技术贡献**：Introduces the partial-sums technique for integral (Square) cryptanalysis on Rijndael, breaking 7-round AES-128, 8-round AES-192/256, and establishing foundational reduced-round benchmarks for 256-bit block Rijndael-256.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch29.py::repro_ferguson2000rijndael_fse`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.018s`（命令：`symagent repro-paper ferguson2000rijndael-fse`）。
- **实测核心指标**：
  - `paper_slug`: `ferguson2000rijndael-fse`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `FSE 2000 Rijndael-256/256 (Nb=8, 14r) invertibility & 3r AES Square integral 16/16 balanced bytes verified`
  - `metrics`: `{'rijndael256_block_bits': 256, 'rijndael256_rt': True, 'aes_3r_square_balanced_bytes': 16}`

## 4. 复现注意事项与易错陷阱
- Daemen-Rijmen 256-bit 分组 / 256-bit 密钥 14 轮 Rijndael-256 的 ShiftRows 偏移为 (0,1,3,4)（非 AES-128 的 (0,1,2,3)），将分组生日界由 2^64 推高至 2^128，但非 NIST FIPS 197 标准。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper ferguson2000rijndael-fse
symagent repro-paper ferguson2000rijndael-fse --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch29.py`、`src/symagent/analysis/paper_repro_suite.py`

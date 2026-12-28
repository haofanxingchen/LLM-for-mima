---
name: paper-iwata2006omac-multi
description: "Paper reproduction playbook for Tetsu Iwata (2006, iwata2006omac-multi) - New Blockcipher Modes of Operation with Beyond the Birthday Bound Security (OMAC/PMAC+)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SM4-CMAC, AES-CMAC, CAMELLIA-CMAC, ARIA-CMAC, 1.2-B, iwata2006omac-multi]
---

# 论文复现指南：New Blockcipher Modes of Operation with Beyond the Birthday Bound Security (OMAC/PMAC+)（2006）

## 1. 论文信息与边界声明
- **论文**：Tetsu Iwata, *"New Blockcipher Modes of Operation with Beyond the Birthday Bound Security (OMAC/PMAC+)"*（FSE 2006 (LNCS 4047)，2006；库内 slug `iwata2006omac-multi`）。
- **原始链接**：https://doi.org/10.1007/11799313_20
- **关联算法**：`sm4-cmac`, `aes-cmac`, `camellia-cmac`, `aria-cmac`｜分类：`1.2-B`。
- **严格边界**：Cross-verifies OMAC1/CMAC subkey doubling on RFC 4493 AES-CMAC and live SM4-128-CMAC tags.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch22.py::repro_iwata2006omac_multi`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.007s`（命令：`symagent repro-paper iwata2006omac-multi`）。
- **实测核心指标**：
  - `paper_slug`: `iwata2006omac-multi`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `OMAC1/CMAC RFC 4493 + SM4-CMAC live verified`
  - `metrics`: `{'aes_empty': 'bb1d6929e95937287fa37d129b756746', 'sm4_empty': '399a9c930964a3d4e38c59da47f0b309'}`

## 4. 复现注意事项与易错陷阱
- SM4-CMAC (GB/T 15852.1 / SP 800-38B) 须严格区分整块（异或 K1）与非整块/空串（10* 填充后异或 K2），GF(2^128) 倍乘常数为 0x87 且不可复用明文加密密钥直接充当裸 CBC-MAC。
- Camellia-CMAC (ISO 9797-1 / RFC 3713) 底层 18/24 轮 Camellia 含 FL/FL^-1 层，须确保 Camellia 块加密与 OMAC1 的 K1/K2 域分离常量 0x87 均严格对齐标准。
- ARIA-CMAC (KS X 1213 / RFC 5794) 底层 ARIA 为 12/14/16 轮对合 SPN（奇偶轮使用不同 S 盒层 SL1/SL2），CMAC 校验须确保底层块加密精确匹配 RFC 5794 向量。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper iwata2006omac-multi
symagent repro-paper iwata2006omac-multi --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch22.py`、`src/symagent/analysis/paper_repro_suite.py`

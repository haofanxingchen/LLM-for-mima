---
name: paper-hadzic2025aes-sbox-mask-tches
description: "Paper reproduction playbook for Vedad Hadžić, Roderick Bloem (2025, hadzic2025aes-sbox-mask-tches) - Efficient and Composable Masked AES S-Box Designs Using Optimized Inverters"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, RIJNDAEL-256, side-channel, hadzic2025aes-sbox-mask-tches]
---

# 论文复现指南：Efficient and Composable Masked AES S-Box Designs Using Optimized Inverters（2025）

## 1. 论文信息与边界声明
- **论文**：Vedad Hadžić, Roderick Bloem, *"Efficient and Composable Masked AES S-Box Designs Using Optimized Inverters"*（TCHES 2025(1)，2025；库内 slug `hadzic2025aes-sbox-mask-tches`）。
- **原始链接**：https://doi.org/10.46586/tches.v2025.i1.656-683
- **关联算法**：`aes`, `rijndael-256`｜分类：`side-channel`。
- **严格边界**：TCHES 2025 depth-3 GF(2^8) inverter exact verification across 256 elements

## 2. 论文核心要点
- **核心摘要与技术贡献**：Constructs depth-3 GF(2^8) inverter towers and the HPC3.1 low-latency gadget to achieve trivially composable hardware-masked AES S-boxes with minimal fresh randomness overhead.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch29.py::repro_hadzic2025aes_sbox_mask_tches`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.008s`（命令：`symagent repro-paper hadzic2025aes-sbox-mask-tches`）。
- **实测核心指标**：
  - `paper_slug`: `hadzic2025aes-sbox-mask-tches`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `TCHES 2025 Hadzic-Bloem masked AES S-box: GF(2^8) low-depth inverter verified exact on all 256 field elements`
  - `metrics`: `{'elements_verified': 256, 'multiplicative_depth': 3}`

## 4. 复现注意事项与易错陷阱
- Daemen-Rijmen 256-bit 分组 / 256-bit 密钥 14 轮 Rijndael-256 的 ShiftRows 偏移为 (0,1,3,4)（非 AES-128 的 (0,1,2,3)），将分组生日界由 2^64 推高至 2^128，但非 NIST FIPS 197 标准。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper hadzic2025aes-sbox-mask-tches
symagent repro-paper hadzic2025aes-sbox-mask-tches --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch29.py`、`src/symagent/analysis/paper_repro_suite.py`

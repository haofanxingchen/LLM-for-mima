---
name: paper-choi2024mac-nmr-ac
description: "Paper reproduction playbook for Wonseok Choi, Jooyoung Lee, Yeongmin Lee (2024, choi2024mac-nmr-ac) - Toward Full n-bit Security and Nonce Misuse Resistance of Block Cipher-Based MACs"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES-CMAC, KUZNYECHIK-CMAC, SM4-CMAC, mac-mode-audit, choi2024mac-nmr-ac]
---

# 论文复现指南：Toward Full n-bit Security and Nonce Misuse Resistance of Block Cipher-Based MACs（2024）

## 1. 论文信息与边界声明
- **论文**：Wonseok Choi, Jooyoung Lee, Yeongmin Lee, *"Toward Full n-bit Security and Nonce Misuse Resistance of Block Cipher-Based MACs"*（ASIACRYPT 2024，2024；库内 slug `choi2024mac-nmr-ac`）。
- **原始链接**：https://doi.org/10.1007/978-981-96-0947-5_9
- **关联算法**：`aes-cmac`, `kuznyechik-cmac`, `sm4-cmac`｜分类：`mac-mode-audit`。
- **严格边界**：对比 64-bit Magma-CMAC、128-bit Kuznyechik-CMAC 生日界与 SM4-SIV 抗 Nonce 重用隐藏明文异或特性。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Analyzes block-cipher-based MACs achieving beyond-birthday-bound and full n-bit security under nonce reuse and faulty nonces, contrasting standard CMAC/PMAC birthday bounds.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch30.py::_repro_choi2024mac_nmr`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.065s`（命令：`symagent repro-paper choi2024mac-nmr-ac`）。
- **实测核心指标**：
  - `verified`: `True`
  - `magma_cmac_birthday_log2`: `32`
  - `kuznyechik_cmac_birthday_log2`: `64`
  - `nmr_full_n_target_log2`: `128`
  - `sm4_siv_hides_pt_xor_under_nonce_reuse`: `True`

## 4. 复现注意事项与易错陷阱
- GOST R 34.13-2015 §5.6 Kuznyechik-CMAC (OMAC1) 采用 128-bit 分组与 Rb=0x87 子密钥派生，须严格区分整块（K1）与非整块 10* 填充（K2），内部碰撞界 2^64 块。
- SM4-CMAC (GB/T 15852.1 / SP 800-38B) 须严格区分整块（异或 K1）与非整块/空串（10* 填充后异或 K2），GF(2^128) 倍乘常数为 0x87 且不可复用明文加密密钥直接充当裸 CBC-MAC。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper choi2024mac-nmr-ac
symagent repro-paper choi2024mac-nmr-ac --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch30.py`、`src/symagent/analysis/paper_repro_suite.py`

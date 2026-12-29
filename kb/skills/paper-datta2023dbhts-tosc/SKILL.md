---
name: paper-datta2023dbhts-tosc
description: "Paper reproduction playbook for Nilanjan Datta, Avijit Dutta, Mridul Nandi, Suprita Talnikar (2023, datta2023dbhts-tosc) - Tight Multi-User Security Bound of DbHtS"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES-CMAC, SM4-CMAC, AES-256-CBC, mac-provable-security, datta2023dbhts-tosc]
---

# 论文复现指南：Tight Multi-User Security Bound of DbHtS（2023）

## 1. 论文信息与边界声明
- **论文**：Nilanjan Datta, Avijit Dutta, Mridul Nandi, Suprita Talnikar, *"Tight Multi-User Security Bound of DbHtS"*（IACR ToSC 2023(1)，2023；库内 slug `datta2023dbhts-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2023.i1.192-223
- **关联算法**：`aes-cmac`, `sm4-cmac`, `aes-256-cbc`｜分类：`mac-provable-security`。
- **严格边界**：定量对比 DbHtS (3n/4) 相对 CMAC (n/2) 的 +16b/+32b 增益并实测 SM4-EAX 两遍认证加密。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Establishes tight 3n/4-bit multi-user beyond-birthday-bound PRF security for Double-block Hash-then-Sum MACs in the ideal-cipher model, improving over n/2-bit single-block CMAC.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch31.py::_repro_datta2023dbhts`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.002s`（命令：`symagent repro-paper datta2023dbhts-tosc`）。
- **实测核心指标**：
  - `verified`: `True`
  - `dbhts_gain_over_cmac_64b`: `16`
  - `dbhts_gain_over_cmac_128b`: `32`
  - `sm4_eax_roundtrip_ok`: `True`

## 4. 复现注意事项与易错陷阱
- SM4-CMAC (GB/T 15852.1 / SP 800-38B) 须严格区分整块（异或 K1）与非整块/空串（10* 填充后异或 K2），GF(2^128) 倍乘常数为 0x87 且不可复用明文加密密钥直接充当裸 CBC-MAC。
- NIST SP 800-38A §F.2.5 AES-256-CBC 若缺少认证标签或暴露填充错误，同样可在 ~2^11 次 CCA 查询内遭 Vaudenay 填充预言机完全解密。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper datta2023dbhts-tosc
symagent repro-paper datta2023dbhts-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch31.py`、`src/symagent/analysis/paper_repro_suite.py`

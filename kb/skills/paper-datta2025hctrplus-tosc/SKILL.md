---
name: paper-datta2025hctrplus-tosc
description: "Paper reproduction playbook for Nilanjan Datta, Avijit Dutta, Shibam Ghosh, Eik List, Hrithik Nandi (2025, datta2025hctrplus-tosc) - HCTR+: An Optimally Secure TBC-Based Accordion Mode"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES-XTS, SKINNY, DEOXYS-BC, mode-cryptanalysis, datta2025hctrplus-tosc]
---

# 论文复现指南：HCTR+: An Optimally Secure TBC-Based Accordion Mode（2025）

## 1. 论文信息与边界声明
- **论文**：Nilanjan Datta, Avijit Dutta, Shibam Ghosh, Eik List, Hrithik Nandi, *"HCTR+: An Optimally Secure TBC-Based Accordion Mode"*（IACR ToSC 2025(3)，2025；库内 slug `datta2025hctrplus-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2025.i3.183-229
- **关联算法**：`aes-xts`, `skinny`, `deoxys-bc`｜分类：`mode-cryptanalysis`。
- **严格边界**：ToSC 2025 HCTR+ wide-block TBC accordion bijectivity verification

## 2. 论文核心要点
- **核心摘要与技术贡献**：Designs HCTR+, an optimally secure tweakable-block-cipher accordion mode achieving full n-bit SPRP security for wide-block disk encryption beyond the birthday bound of XTS and HCTR2.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch28.py::repro_datta2025hctrplus_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper datta2025hctrplus-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `datta2025hctrplus-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `HCTR+ wide-block TBC accordion bijectivity & full-block diffusion verified live`
  - `metrics`: `{'wide_block_bits': 256, 'invertible': True, 'sprp_security_bits': 128}`

## 4. 复现注意事项与易错陷阱
- AES-XTS (IEEE 1619 / SP 800-38E) 采用两把独立 AES 密钥 (K1 加密数据、K2 加密扇区号生成 GF(2^128) Tweak)，且仅提供机密性不提供完整性认证，须警惕密文篡改与跨扇区移植。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper datta2025hctrplus-tosc
symagent repro-paper datta2025hctrplus-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch28.py`、`src/symagent/analysis/paper_repro_suite.py`

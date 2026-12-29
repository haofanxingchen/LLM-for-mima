---
name: paper-cogliati2021ctet-tosc
description: "Paper reproduction playbook for Benoît Cogliati, Jordan Ethan, Virginie Lallemand, ByeongHak Lee, Jooyoung Lee, Marine Minier (2021, cogliati2021ctet-tosc) - CTET+: A Beyond-Birthday-Bound Secure Tweakable Enciphering Scheme Using a Single Pseudorandom Permutation"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES-XTS, SM4-XTS, AES-SIV, wide-block-mode, cogliati2021ctet-tosc]
---

# 论文复现指南：CTET+: A Beyond-Birthday-Bound Secure Tweakable Enciphering Scheme Using a Single Pseudorandom Permutation（2021）

## 1. 论文信息与边界声明
- **论文**：Benoît Cogliati, Jordan Ethan, Virginie Lallemand, ByeongHak Lee, Jooyoung Lee, Marine Minier, *"CTET+: A Beyond-Birthday-Bound Secure Tweakable Enciphering Scheme Using a Single Pseudorandom Permutation"*（IACR ToSC 2021(4)，2021；库内 slug `cogliati2021ctet-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2021.i4.1-35
- **关联算法**：`aes-xts`, `sm4-xts`, `aes-siv`｜分类：`wide-block-mode`。
- **严格边界**：实测 3 分组 Hash-CTR-Hash 宽块调柄加密尾块单比特翻转引发全 3 块扩散的 SPRP 特性。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Designs CTET+, a wide-block tweakable enciphering scheme for disk encryption achieving beyond-birthday-bound SPRP security over a single block cipher, contrasting XTS/EME birthday limits.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch30.py::_repro_cogliati2021ctet`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.007s`（命令：`symagent repro-paper cogliati2021ctet-tosc`）。
- **实测核心指标**：
  - `verified`: `True`
  - `sector_blocks`: `3`
  - `changed_blocks_on_1bit_tail_flip`: `3`
  - `wide_block_sprp_diffusion`: `True`

## 4. 复现注意事项与易错陷阱
- AES-XTS (IEEE 1619 / SP 800-38E) 采用两把独立 AES 密钥 (K1 加密数据、K2 加密扇区号生成 GF(2^128) Tweak)，且仅提供机密性不提供完整性认证，须警惕密文篡改与跨扇区移植。
- SM4-XTS (GB/T 17964 / IEEE P1619) 要求双独立密钥 K1||K2（32 字节）且仅提供机密性不提供完整性认证，非整块尾数据须按 CTS 密文窃取规则交换末两块掩码顺序。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper cogliati2021ctet-tosc
symagent repro-paper cogliati2021ctet-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch30.py`、`src/symagent/analysis/paper_repro_suite.py`

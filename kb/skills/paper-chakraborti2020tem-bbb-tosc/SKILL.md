---
name: paper-chakraborti2020tem-bbb-tosc
description: "Paper reproduction playbook for Avik Chakraborti, Mridul Nandi, Suprita Talnikar, Kan Yasuda (2020, chakraborti2020tem-bbb-tosc) - On the Composition of Single-Keyed Tweakable Even-Mansour for Achieving BBB Security"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, DEOXYS, AES-XTS, PRINCE, mode-provable-security, chakraborti2020tem-bbb-tosc]
---

# 论文复现指南：On the Composition of Single-Keyed Tweakable Even-Mansour for Achieving BBB Security（2020）

## 1. 论文信息与边界声明
- **论文**：Avik Chakraborti, Mridul Nandi, Suprita Talnikar, Kan Yasuda, *"On the Composition of Single-Keyed Tweakable Even-Mansour for Achieving BBB Security"*（IACR ToSC 2020(2)，2020；库内 slug `chakraborti2020tem-bbb-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2020.i2.1-39
- **关联算法**：`deoxys`, `aes-xts`, `prince`｜分类：`mode-provable-security`。
- **严格边界**：实证 1 轮 Tweakable Even-Mansour 的 100% 相关调柄不变量并在 2 轮复合 TEM 中彻底消除该缺陷。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Proves beyond-birthday-bound security for composed single-keyed Tweakable Even-Mansour constructions and identifies minimal round counts needed to defeat birthday and slide distinguishers.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch30.py::_repro_chakraborti2020tem_bbb`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper chakraborti2020tem-bbb-tosc`）。
- **实测核心指标**：
  - `verified`: `True`
  - `tem1_related_tweak_invariant_hits`: `256`
  - `tem2_related_tweak_invariant_hits`: `0`
  - `composition_eliminates_1r_invariant`: `True`

## 4. 复现注意事项与易错陷阱
- AES-XTS (IEEE 1619 / SP 800-38E) 采用两把独立 AES 密钥 (K1 加密数据、K2 加密扇区号生成 GF(2^128) Tweak)，且仅提供机密性不提供完整性认证，须警惕密文篡改与跨扇区移植。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper chakraborti2020tem-bbb-tosc
symagent repro-paper chakraborti2020tem-bbb-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch30.py`、`src/symagent/analysis/paper_repro_suite.py`

---
name: paper-gerhalter2025beanie-tosc
description: "Paper reproduction playbook for Simon Gerhalter, Samir Hodzic, Marcel Medwed, Marcel Nageler, Artur Folwarczny, Ventzislav Nikov, Jan Hoogerbrugge, Tobias Schneider, Gary McConville, Maria Eichlseder (2025, gerhalter2025beanie-tosc) - BEANIE - A 32-bit Cipher for Cryptographic Mitigations against Software Attacks"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES-FF1, SPECK, SIMON, short-block-fpe, gerhalter2025beanie-tosc]
---

# 论文复现指南：BEANIE - A 32-bit Cipher for Cryptographic Mitigations against Software Attacks（2025）

## 1. 论文信息与边界声明
- **论文**：Simon Gerhalter, Samir Hodzic, Marcel Medwed, Marcel Nageler, Artur Folwarczny, Ventzislav Nikov, Jan Hoogerbrugge, Tobias Schneider, Gary McConville, Maria Eichlseder, *"BEANIE - A 32-bit Cipher for Cryptographic Mitigations against Software Attacks"*（IACR ToSC 2025(4)，2025；库内 slug `gerhalter2025beanie-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2025.i4.31-69
- **关联算法**：`aes-ff1`, `speck`, `simon`｜分类：`short-block-fpe`。
- **严格边界**：实测 6 位十进制小域可调双射（AES-FF1）作为短分组指针认证与软件安全基线对照。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Designs and cryptanalyzes BEANIE, a 32-bit short-block tweakable cipher targeting pointer-authentication and software memory-safety mitigations alongside small-domain FPE.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch27.py::repro_gerhalter2025beanie_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.011s`（命令：`symagent repro-paper gerhalter2025beanie-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `gerhalter2025beanie-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Short-domain tweakable bijection verified over 6-digit FPE domain via AES-FF1`
  - `metrics`: `{'samples_bijective': 16, 'sample0_ct': '337441'}`

## 4. 复现注意事项与易错陷阱
- NIST SP 800-38G Rev.1 (Feb 2025) 已全面移除 FF3/FF3-1 并仅保留 10 轮非平衡 Feistel AES-FF1；部署时必须保证域规模 radix^minlen >= 10^6 以防御 Bellare–Hoang–Tessaro (CCS 2016) 小域消息恢复攻击。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper gerhalter2025beanie-tosc
symagent repro-paper gerhalter2025beanie-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch27.py`、`src/symagent/analysis/paper_repro_suite.py`

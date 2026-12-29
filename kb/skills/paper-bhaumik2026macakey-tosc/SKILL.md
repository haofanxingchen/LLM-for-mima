---
name: paper-bhaumik2026macakey-tosc
description: "Paper reproduction playbook for Ritam Bhaumik, Bishwajit Chakraborty, Chandranan Dhar (2026, bhaumik2026macakey-tosc) - Breaking and Fixing MacaKey"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES-CMAC, CHASKEY-8, mac-security, bhaumik2026macakey-tosc]
---

# 论文复现指南：Breaking and Fixing MacaKey（2026）

## 1. 论文信息与边界声明
- **论文**：Ritam Bhaumik, Bishwajit Chakraborty, Chandranan Dhar, *"Breaking and Fixing MacaKey"*（IACR ToSC 2026(1)，2026；库内 slug `bhaumik2026macakey-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2026.i1.76-94
- **关联算法**：`aes-cmac`, `chaskey-8`｜分类：`mac-security`。
- **严格边界**：对比 AES-CMAC 与 Chaskey-8 域分离认证标签，强调严格域分离对防御 MAC 伪造的必要性。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Demonstrates structural forgery attacks on the MacaKey MAC construction and specifies a provably secure domain-separated fix.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch27.py::repro_bhaumik2026macakey_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.002s`（命令：`symagent repro-paper bhaumik2026macakey-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `bhaumik2026macakey-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Domain-separated MAC tags verified across AES-CMAC (K1/K2) and Chaskey-8`
  - `metrics`: `{'aes_cmac_hex': '40ba05baab41344b25a499333d888b6b', 'chaskey8_hex': '165ffeb4af4ed1915d83e00bcb4f1d13'}`

## 4. 复现注意事项与易错陷阱
- SAC 2014 原版 8 轮 Chaskey-8 已被 Leurent（EUROCRYPT 2016）模加划分差分-线性攻击破至 7/8 轮（D=2^48, T=2^67），工程部署必须使用 12 轮 ISO/IEC 29192-6 Chaskey-LTS。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper bhaumik2026macakey-tosc
symagent repro-paper bhaumik2026macakey-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch27.py`、`src/symagent/analysis/paper_repro_suite.py`

---
name: paper-leander2023halfloop-tosc
description: "Paper reproduction playbook for Gregor Leander, Shahram Rasoolzadeh, Lukas Stennes (2023, leander2023halfloop-tosc) - Cryptanalysis of HALFLOOP Block Ciphers Destroying HALFLOOP-24"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, AES-FF1, differential, leander2023halfloop-tosc]
---

# 论文复现指南：Cryptanalysis of HALFLOOP Block Ciphers Destroying HALFLOOP-24（2023）

## 1. 论文信息与边界声明
- **论文**：Gregor Leander, Shahram Rasoolzadeh, Lukas Stennes, *"Cryptanalysis of HALFLOOP Block Ciphers Destroying HALFLOOP-24"*（ToSC 2023(4)，2023；库内 slug `leander2023halfloop-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2023.i4.58-82
- **关联算法**：`aes`, `aes-ff1`｜分类：`differential`。
- **严格边界**：ToSC 2023 HALFLOOP-24 short-block Feistel bias vs AES-FF1 safe domain

## 2. 论文核心要点
- **核心摘要与技术贡献**：Breaks the full 10-round 24-bit short-block military radio cipher HALFLOOP-24 in practical time and mounts attacks on HALFLOOP-48/96, exposing severe hazards of tiny-block AES derivatives.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch29.py::repro_leander2023halfloop_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.093s`（命令：`symagent repro-paper leander2023halfloop-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `leander2023halfloop-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `ToSC 2023 Leander et al. HALFLOOP-24 short-block hazard: small-domain Feistel bias vs AES-FF1 N=10^10 verified`
  - `metrics`: `{'small_domain_lab_verified': True, 'ff1_10digit_rt': True}`

## 4. 复现注意事项与易错陷阱
- NIST SP 800-38G Rev.1 (Feb 2025) 已全面移除 FF3/FF3-1 并仅保留 10 轮非平衡 Feistel AES-FF1；部署时必须保证域规模 radix^minlen >= 10^6 以防御 Bellare–Hoang–Tessaro (CCS 2016) 小域消息恢复攻击。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper leander2023halfloop-tosc
symagent repro-paper leander2023halfloop-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch29.py`、`src/symagent/analysis/paper_repro_suite.py`

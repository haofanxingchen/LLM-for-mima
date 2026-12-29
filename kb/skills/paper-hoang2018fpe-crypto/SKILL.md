---
name: paper-hoang2018fpe-crypto
description: "Paper reproduction playbook for Viet Tung Hoang, Stefano Tessaro, Ni Trieu (2018, hoang2018fpe-crypto) - The Curse of Small Domains: New Attacks on Format-Preserving Encryption"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES-FF1, AES, mode-cryptanalysis, hoang2018fpe-crypto]
---

# 论文复现指南：The Curse of Small Domains: New Attacks on Format-Preserving Encryption（2018）

## 1. 论文信息与边界声明
- **论文**：Viet Tung Hoang, Stefano Tessaro, Ni Trieu, *"The Curse of Small Domains: New Attacks on Format-Preserving Encryption"*（CRYPTO 2018 (LNCS 10991)，2018；库内 slug `hoang2018fpe-crypto`）。
- **原始链接**：https://doi.org/10.1007/978-3-319-96884-1_8
- **关联算法**：`aes-ff1`, `aes`｜分类：`mode-cryptanalysis`。
- **严格边界**：CRYPTO 2018 small-domain Feistel FPE statistical collision bias

## 2. 论文核心要点
- **核心摘要与技术贡献**：Improves small-domain message-recovery and slide attacks against both FF3-1 and low-domain FF1 by orders of magnitude, establishing tight concrete security bounds for Feistel FPE.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch28.py::repro_hoang2018fpe_crypto`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.094s`（命令：`symagent repro-paper hoang2018fpe-crypto`）。
- **实测核心指标**：
  - `paper_slug`: `hoang2018fpe-crypto`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Curse of small domains verified live: 3r small-domain Feistel collision bias z>3.5 vs SP 800-38G Rev.1 N>=10^6 guard`
  - `metrics`: `{'z_score_3r': 5.55, 'rev1_min_domain': 1000000}`

## 4. 复现注意事项与易错陷阱
- NIST SP 800-38G Rev.1 (Feb 2025) 已全面移除 FF3/FF3-1 并仅保留 10 轮非平衡 Feistel AES-FF1；部署时必须保证域规模 radix^minlen >= 10^6 以防御 Bellare–Hoang–Tessaro (CCS 2016) 小域消息恢复攻击。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper hoang2018fpe-crypto
symagent repro-paper hoang2018fpe-crypto --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch28.py`、`src/symagent/analysis/paper_repro_suite.py`

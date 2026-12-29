---
name: paper-bellare2016fpe-feistel-ccs
description: "Paper reproduction playbook for Mihir Bellare, Viet Tung Hoang, Stefano Tessaro (2016, bellare2016fpe-feistel-ccs) - Message-Recovery Attacks on Feistel-Based Format-Preserving Encryption"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES-FF1, fpe-cryptanalysis, bellare2016fpe-feistel-ccs]
---

# 论文复现指南：Message-Recovery Attacks on Feistel-Based Format-Preserving Encryption（2016）

## 1. 论文信息与边界声明
- **论文**：Mihir Bellare, Viet Tung Hoang, Stefano Tessaro, *"Message-Recovery Attacks on Feistel-Based Format-Preserving Encryption"*（ACM CCS 2016，2016；库内 slug `bellare2016fpe-feistel-ccs`）。
- **原始链接**：https://doi.org/10.1145/2976749.2978390
- **关联算法**：`aes-ff1`｜分类：`fpe-cryptanalysis`。
- **严格边界**：逐比特通过 AES-128-FF1 Sample 2 含 Tweak 向量（6124200773），并标注 N < 10^6 小域消息恢复风险。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Demonstrates practical message-recovery attacks against 10-round FF1 and 8-round FF3 over small domains (N < 10^6), prompting NIST SP 800-38G Rev. 1 to raise FF1's minimum domain size to 1,000,000.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch27.py::repro_bellare2016fpe_feistel_ccs`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper bellare2016fpe-feistel-ccs`）。
- **实测核心指标**：
  - `paper_slug`: `bellare2016fpe-feistel-ccs`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `AES-128-FF1 Sample 2 tweak vector verified bit-exact (6124200773) & small-domain N>=10^6 guard confirmed`
  - `metrics`: `{'sample2_ct': '6124200773', 'alt_tweak_ct': '8880184345', 'min_domain_rev1': 1000000}`

## 4. 复现注意事项与易错陷阱
- NIST SP 800-38G Rev.1 (Feb 2025) 已全面移除 FF3/FF3-1 并仅保留 10 轮非平衡 Feistel AES-FF1；部署时必须保证域规模 radix^minlen >= 10^6 以防御 Bellare–Hoang–Tessaro (CCS 2016) 小域消息恢复攻击。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper bellare2016fpe-feistel-ccs
symagent repro-paper bellare2016fpe-feistel-ccs --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch27.py`、`src/symagent/analysis/paper_repro_suite.py`

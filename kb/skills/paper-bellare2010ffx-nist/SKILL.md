---
name: paper-bellare2010ffx-nist
description: "Paper reproduction playbook for Mihir Bellare, Phillip Rogaway, Terence Spies (2010, bellare2010ffx-nist) - The FFX Mode of Operation for Format-Preserving Encryption (Draft 1.1)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES-FF1, AES, fpe-standard, bellare2010ffx-nist]
---

# 论文复现指南：The FFX Mode of Operation for Format-Preserving Encryption (Draft 1.1)（2010）

## 1. 论文信息与边界声明
- **论文**：Mihir Bellare, Phillip Rogaway, Terence Spies, *"The FFX Mode of Operation for Format-Preserving Encryption (Draft 1.1)"*（NIST Modes Development Proposal 2010，2010；库内 slug `bellare2010ffx-nist`）。
- **原始链接**：https://web.cs.ucdavis.edu/~rogaway/papers/ffx.pdf
- **关联算法**：`aes-ff1`, `aes`｜分类：`fpe-standard`。
- **严格边界**：逐比特通过 FFX / NIST SP 800-38G AES-128-FF1 Sample 1（0123456789 -> 2433477484）。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Specifies the FFX unbalanced-Feistel tweakable FPE framework with CBC-MAC PRF round function over arbitrary radix strings, directly forming the basis of NIST SP 800-38G FF1.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch27.py::repro_bellare2010ffx_nist`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper bellare2010ffx-nist`）。
- **实测核心指标**：
  - `paper_slug`: `bellare2010ffx-nist`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `FFX / NIST SP 800-38G AES-128-FF1 Sample 1 verified bit-exact (0123456789 -> 2433477484)`
  - `metrics`: `{'sample1_ct': '2433477484', 'roundtrip_exact': True}`

## 4. 复现注意事项与易错陷阱
- NIST SP 800-38G Rev.1 (Feb 2025) 已全面移除 FF3/FF3-1 并仅保留 10 轮非平衡 Feistel AES-FF1；部署时必须保证域规模 radix^minlen >= 10^6 以防御 Bellare–Hoang–Tessaro (CCS 2016) 小域消息恢复攻击。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper bellare2010ffx-nist
symagent repro-paper bellare2010ffx-nist --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch27.py`、`src/symagent/analysis/paper_repro_suite.py`

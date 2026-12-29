---
name: paper-bellare2009fpe-sac
description: "Paper reproduction playbook for Mihir Bellare, Thomas Ristenpart, Phillip Rogaway, Till Stegers (2009, bellare2009fpe-sac) - Format-Preserving Encryption"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES-FF1, AES, fpe-foundation, bellare2009fpe-sac]
---

# 论文复现指南：Format-Preserving Encryption（2009）

## 1. 论文信息与边界声明
- **论文**：Mihir Bellare, Thomas Ristenpart, Phillip Rogaway, Till Stegers, *"Format-Preserving Encryption"*（SAC 2009，2009；库内 slug `bellare2009fpe-sac`）。
- **原始链接**：https://doi.org/10.1007/978-3-642-13959-8_19
- **关联算法**：`aes-ff1`, `aes`｜分类：`fpe-foundation`。
- **严格边界**：在非 2 幂有限域 Z_97 上实测循环游走（Cycle-Walking）FPE 严格双射构造。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Establishes the foundational formal security model for Format-Preserving Encryption (FPE), introducing rank-then-encipher, cycle-walking, and unbalanced Feistel constructions over arbitrary finite domains.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch27.py::repro_bellare2009fpe_sac`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper bellare2009fpe-sac`）。
- **实测核心指标**：
  - `paper_slug`: `bellare2009fpe-sac`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Cycle-walking FPE exact bijection proved over non-power-of-two domain Z_97`
  - `metrics`: `{'domain_size': 97, 'bijective': True, 'sample_map_0': 81}`

## 4. 复现注意事项与易错陷阱
- NIST SP 800-38G Rev.1 (Feb 2025) 已全面移除 FF3/FF3-1 并仅保留 10 轮非平衡 Feistel AES-FF1；部署时必须保证域规模 radix^minlen >= 10^6 以防御 Bellare–Hoang–Tessaro (CCS 2016) 小域消息恢复攻击。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper bellare2009fpe-sac
symagent repro-paper bellare2009fpe-sac --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch27.py`、`src/symagent/analysis/paper_repro_suite.py`

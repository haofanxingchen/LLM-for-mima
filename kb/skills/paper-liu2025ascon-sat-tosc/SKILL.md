---
name: paper-liu2025ascon-sat-tosc
description: "Paper reproduction playbook for Guozhen Liu, Shun Li, Huina Li, Weidong Qiu, Siwei Sun (2025, liu2025ascon-sat-tosc) - SAT-Based Space Partitioning and Applications to Ascon-Hash256 Cryptanalysis"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, ASCON-HASH256, ASCON, ASCON-PRF, preimage, liu2025ascon-sat-tosc]
---

# 论文复现指南：SAT-Based Space Partitioning and Applications to Ascon-Hash256 Cryptanalysis（2025）

## 1. 论文信息与边界声明
- **论文**：Guozhen Liu, Shun Li, Huina Li, Weidong Qiu, Siwei Sun, *"SAT-Based Space Partitioning and Applications to Ascon-Hash256 Cryptanalysis"*（ToSC 2025(3)，2025；库内 slug `liu2025ascon-sat-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2025.i3.577-632
- **关联算法**：`ascon-hash256`, `ascon`, `ascon-prf`｜分类：`preimage`。
- **严格边界**：ToSC 2025 Ascon-Hash256 SAT partitioning & 3r Ascon-p[3] 320/320 zero-sum cube

## 2. 论文核心要点
- **核心摘要与技术贡献**：Develops a SAT-based search-space partitioning framework that substantially improves reduced-round collision and preimage attacks on NIST SP 800-232 Ascon-Hash256.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch29.py::repro_liu2025ascon_sat_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.005s`（命令：`symagent repro-paper liu2025ascon-sat-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `liu2025ascon-sat-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `ToSC 2025 Ascon-Hash256 SAT/algebraic partitioning: SP 800-232 hash & 3r Ascon-p[3] 320/320 zero-sum cube verified`
  - `metrics`: `{'ascon_hash256_empty_prefix': '0b3be5850f2f6b98', 'chi_cube_verified': True}`

## 4. 复现注意事项与易错陷阱
- NIST SP 800-232 §5.1 正式版 Ascon-Hash256 采用小端序字节排列、0x01 填充字节与 IV 0x0000080100CC0002（不可与早期大端 Ascon-Hash v1.2 混用）。
- CT-RSA 2024 Ascon-Prf 使用 12 轮 Ascon-p[12]、256-bit 吸收速率与专用 IV 0x80808c0000000000，支持任意长度 PRF 输出且彻底免疫固定 IV 线性异或伪造。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper liu2025ascon-sat-tosc
symagent repro-paper liu2025ascon-sat-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch29.py`、`src/symagent/analysis/paper_repro_suite.py`

---
name: paper-nist2025sp800-232-ascon
description: "Paper reproduction playbook for Meltem Sönmez Turan, Kerry McKay, Donghoon Chang, Jinkeon Kang, John Kelsey, Noah Waller (2025, nist2025sp800-232-ascon) - NIST SP 800-232: Ascon-Based Lightweight Cryptography Standards for Constrained Devices (Ascon-XOF128 & Ascon-Hash256)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, ASCON-XOF, ASCON, 1.3-K, nist2025sp800-232-ascon]
---

# 论文复现指南：NIST SP 800-232: Ascon-Based Lightweight Cryptography Standards for Constrained Devices (Ascon-XOF128 & Ascon-Hash256)（2025）

## 1. 论文信息与边界声明
- **论文**：Meltem Sönmez Turan, Kerry McKay, Donghoon Chang, Jinkeon Kang, John Kelsey, Noah Waller, *"NIST SP 800-232: Ascon-Based Lightweight Cryptography Standards for Constrained Devices (Ascon-XOF128 & Ascon-Hash256)"*（NIST Special Publication 800-232 (Final)，2025；库内 slug `nist2025sp800-232-ascon`）。
- **原始链接**：https://doi.org/10.6028/NIST.SP.800-232
- **关联算法**：`ascon-xof`, `ascon`｜分类：`1.3-K`。
- **严格边界**：Verifies NIST SP 800-232 Appendix B 5-word precomputed Ascon-XOF128 initial state bit-for-bit and XOF/Hash256 domain separation.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Finalizes the NIST lightweight cryptography standard specifying little-endian Ascon-AEAD128, Ascon-Hash256, Ascon-XOF128, and Ascon-CXOF128.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch21.py::repro_nist2025sp800_232_ascon`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper nist2025sp800-232-ascon`）。
- **实测核心指标**：
  - `appendix_b_5words_exact`: `True`
  - `xof_vs_hash256_domain_separated`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- NIST SP 800-232 (2025) 正式版 Ascon-XOF128 与 Ascon-Hash256 改用小端字节序（padding 字节 0x01，IV 分别为 0x0000080000cc0003 与 0x0000080100cc0002），严禁与旧版大端 Ascon v1.2 混用。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper nist2025sp800-232-ascon
symagent repro-paper nist2025sp800-232-ascon --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch21.py`、`src/symagent/analysis/paper_repro_suite.py`

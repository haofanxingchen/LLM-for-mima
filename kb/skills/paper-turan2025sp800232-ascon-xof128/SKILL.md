---
name: paper-turan2025sp800232-ascon-xof128
description: "Paper reproduction playbook for Meltem Sönmez Turan, Kerry McKay, Cagdas Calik, Donghoon Chang, Lawrence Bassham (2025, turan2025sp800232-ascon-xof128) - NIST SP 800-232 Section 5.2: Finalized Little-Endian Ascon-XOF128 Extendable-Output Standard"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, ASCON-XOF128, ASCON-XOF, hash-sponge, turan2025sp800232-ascon-xof128]
---

# 论文复现指南：NIST SP 800-232 Section 5.2: Finalized Little-Endian Ascon-XOF128 Extendable-Output Standard（2025）

## 1. 论文信息与边界声明
- **论文**：Meltem Sönmez Turan, Kerry McKay, Cagdas Calik, Donghoon Chang, Lawrence Bassham, *"NIST SP 800-232 Section 5.2: Finalized Little-Endian Ascon-XOF128 Extendable-Output Standard"*（NIST Special Publication 800-232 §5.2，2025；库内 slug `turan2025sp800232-ascon-xof128`）。
- **原始链接**：https://csrc.nist.gov/pubs/sp/800/232/final#section-5-2
- **关联算法**：`ascon-xof128`, `ascon-xof`｜分类：`hash-sponge`。
- **严格边界**：NIST SP 800-232 §5.2 Ascon-XOF128 prefix & IV check

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch26.py::repro_turan2025sp800232_ascon_xof128`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper turan2025sp800232-ascon-xof128`）。
- **实测核心指标**：
  - `paper_slug`: `turan2025sp800232-ascon-xof128`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `NIST SP 800-232 §5.2 Ascon-XOF128 prefix consistency and IV domain separation verified`
  - `metrics`: `{'xof32': '473d5e6164f58b39dfd84aacdb8ae42ec2d91fed33388ee0d960d9b3993295c6'}`

## 4. 复现注意事项与易错陷阱
- NIST SP 800-232 §5.2 正式版 Ascon-XOF128 采用小端序与 IV 0x0000080000CC0003（输出长字段为 0），与 Ascon-Hash256 在初态即完全域分离。
- NIST SP 800-232 (2025) 正式版 Ascon-XOF128 与 Ascon-Hash256 改用小端字节序（padding 字节 0x01，IV 分别为 0x0000080000cc0003 与 0x0000080100cc0002），严禁与旧版大端 Ascon v1.2 混用。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper turan2025sp800232-ascon-xof128
symagent repro-paper turan2025sp800232-ascon-xof128 --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch26.py`、`src/symagent/analysis/paper_repro_suite.py`

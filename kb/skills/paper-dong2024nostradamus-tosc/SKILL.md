---
name: paper-dong2024nostradamus-tosc
description: "Paper reproduction playbook for Xiaoyang Dong, Jian Guo, Shun Li, Phuong Pham, Tao Zhang (2024, dong2024nostradamus-tosc) - Improved Meet-in-the-Middle Nostradamus Attacks on AES-Like Hashing"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, RIJNDAEL-256, WHIRLPOOL, herding, dong2024nostradamus-tosc]
---

# 论文复现指南：Improved Meet-in-the-Middle Nostradamus Attacks on AES-Like Hashing（2024）

## 1. 论文信息与边界声明
- **论文**：Xiaoyang Dong, Jian Guo, Shun Li, Phuong Pham, Tao Zhang, *"Improved Meet-in-the-Middle Nostradamus Attacks on AES-Like Hashing"*（ToSC 2024(1)，2024；库内 slug `dong2024nostradamus-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2024.i1.158-187
- **关联算法**：`aes`, `rijndael-256`, `whirlpool`｜分类：`herding`。
- **严格边界**：ToSC 2024 AES-Davies-Meyer 16-leaf Nostradamus diamond tree live collisions

## 2. 论文核心要点
- **核心摘要与技术贡献**：Combines MILP-automated Meet-in-the-Middle preimage search with Kelsey-Kohno diamond herding to mount improved Nostradamus herding attacks on round-reduced AES-like and Whirlpool hash modes.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch29.py::repro_dong2024nostradamus_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.095s`（命令：`symagent repro-paper dong2024nostradamus-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `dong2024nostradamus-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `ToSC 2024 Dong et al. Nostradamus AES-Davies-Meyer 16-leaf diamond tree (15/15 live collisions) verified`
  - `metrics`: `{'leaves': 16, 'diamond_merges': 15, 'root_digest_10b': 388}`

## 4. 复现注意事项与易错陷阱
- Daemen-Rijmen 256-bit 分组 / 256-bit 密钥 14 轮 Rijndael-256 的 ShiftRows 偏移为 (0,1,3,4)（非 AES-128 的 (0,1,2,3)），将分组生日界由 2^64 推高至 2^128，但非 NIST FIPS 197 标准。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper dong2024nostradamus-tosc
symagent repro-paper dong2024nostradamus-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch29.py`、`src/symagent/analysis/paper_repro_suite.py`

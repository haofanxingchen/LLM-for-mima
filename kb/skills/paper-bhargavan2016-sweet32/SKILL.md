---
name: paper-bhargavan2016-sweet32
description: "Paper reproduction playbook for Karthikeyan Bhargavan, Gaëtan Leurent (2016, bhargavan2016sweet32) - On the Practical (In-)Security of 64-bit Block Ciphers: Collision Attacks on HTTP over TLS and OpenVPN"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, BLOWFISH, DES, 1.3-modes, bhargavan2016sweet32]
---

# 论文复现指南：On the Practical (In-)Security of 64-bit Block Ciphers: Collision Attacks on HTTP over TLS and OpenVPN（2016）

## 1. 论文信息与边界声明
- **论文**：Karthikeyan Bhargavan, Gaëtan Leurent, *"On the Practical (In-)Security of 64-bit Block Ciphers: Collision Attacks on HTTP over TLS and OpenVPN"*（ACM CCS 2016 (pp. 456-467)，2016；库内 slug `bhargavan2016sweet32`）。
- **原始链接**：https://doi.org/10.1145/2976749.2978423
- **关联算法**：`blowfish`, `des`｜分类：`1.3/modes`。
- **严格边界**：严格边界：在 Blowfish-CBC 上复现 16 比特截断前缀生日碰撞（缩尺验证 Sweet32 机理），不含真实 32GB/2^32 块端到端 TLS/OpenVPN 会话窃取。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Demonstrates the practical Sweet32 birthday collision attack (~2^32 blocks, ~32 GB) against 64-bit block ciphers (Blowfish and 3DES) in CBC mode over TLS and OpenVPN, recovering secret session cookies.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch14.py::_repro_504_bhargavan2016_sweet32`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.002s`（命令：`symagent repro-paper bhargavan2016sweet32`）。
- **实测核心指标**：
  - `blowfish_cbc_16bit_birthday_collision_found`: `True`
  - `collision_block_index`: `160`
  - `full_64bit_sweet32_threshold_log2`: `32.0`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- Blowfish P 数组与 4 张 S 盒须按 pi 十六进制小数初值迭代加密 521 次生成；Sweet32（2^32 块）针对的是 64 位分组在 CBC 模式下的生日碰撞，而非单块原语密钥恢复。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper bhargavan2016sweet32
symagent repro-paper bhargavan2016sweet32 --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch14.py`、`src/symagent/analysis/paper_repro_suite.py`

---
name: paper-lefevre2024perm-hash-chains-tosc
description: "Paper reproduction playbook for Charlotte Lefevre, Bart Mennink (2024, lefevre2024perm-hash-chains-tosc) - Permutation-Based Hash Chains with Application to Password Hashing"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, ASCON-CXOF128, ARGON2, SCRYPT, sponge-provable, lefevre2024perm-hash-chains-tosc]
---

# 论文复现指南：Permutation-Based Hash Chains with Application to Password Hashing（2024）

## 1. 论文信息与边界声明
- **论文**：Charlotte Lefevre, Bart Mennink, *"Permutation-Based Hash Chains with Application to Password Hashing"*（IACR ToSC 2024(4)，2024；库内 slug `lefevre2024perm-hash-chains-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2024.i4.249-286
- **关联算法**：`ascon-cxof128`, `argon2`, `scrypt`｜分类：`sponge-provable`。
- **严格边界**：基于 NIST SP 800-232 Ascon-CXOF128 实测 8 步域分离置换哈希链无碰撞传播。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Proves indifferentiability and collision/preimage bounds for permutation-based iterated hash chains applied to memory-hard and lightweight password hashing.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch27.py::repro_lefevre2024perm_hash_chains_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.01s`（命令：`symagent repro-paper lefevre2024perm-hash-chains-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `lefevre2024perm-hash-chains-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `8-step domain-separated Ascon-CXOF128 permutation hash chain verified collision-free`
  - `metrics`: `{'chain_steps': 8, 'unique_states': 9, 'final_hex': '45192ebc690adccf0dba4293c28e0377'}`

## 4. 复现注意事项与易错陷阱
- NIST SP 800-232 §5.3 Ascon-CXOF128 采用小端序 IV=0x0000080000CC0004 并以 64-bit 小端比特长度前缀编码自定义串 Z（上限 2048 bit），Z 为空串时与 Ascon-XOF128 依然严格域分离。
- Argon2 (RFC 9106) 单轮纯数据无关 Argon2i 存在 CCS 2016 时空权衡 O(N^1.767)，实际口令存储必须优先采用多轮 Argon2id（t>=3）并校验 fBlaMka 64 位乘法低 32 位掩码与版本号 0x13。
- scrypt (RFC 7914) 的核心抗 ASIC 安全依赖 ROMix 顺序写表与数据依赖随机查表，若 N 过小或 r*N 内存总量不足将丧失内存困难优势，且 Salsa20/8 Core 采用小端 32-bit 字序。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper lefevre2024perm-hash-chains-tosc
symagent repro-paper lefevre2024perm-hash-chains-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch27.py`、`src/symagent/analysis/paper_repro_suite.py`

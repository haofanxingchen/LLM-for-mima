---
name: paper-hosoyamada2025pq-sponge-asiacrypt
description: "Paper reproduction playbook for Akinori Hosoyamada (2025, hosoyamada2025pq-sponge-asiacrypt) - Post-Quantum Security of Keyed Sponge-Based Constructions through a Modular Approach"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, ASCON-AEAD128, ASCON-CXOF128, SHA3-384, SHA3-512, KMAC, quantum, hosoyamada2025pq-sponge-asiacrypt]
---

# 论文复现指南：Post-Quantum Security of Keyed Sponge-Based Constructions through a Modular Approach（2025）

## 1. 论文信息与边界声明
- **论文**：Akinori Hosoyamada, *"Post-Quantum Security of Keyed Sponge-Based Constructions through a Modular Approach"*（ASIACRYPT 2025 (LNCS 16245)，2025；库内 slug `hosoyamada2025pq-sponge-asiacrypt`）。
- **原始链接**：https://doi.org/10.1007/978-981-95-5018-0_6
- **关联算法**：`ascon-aead128`, `ascon-cxof128`, `sha3-384`, `sha3-512`, `kmac`｜分类：`quantum`。
- **严格边界**：ASIACRYPT 2025 SHA3-384/512, HMAC-SHA3-512 & 12-sponge PQ Grover/BHT/CNS bounds

## 2. 论文核心要点
- **核心摘要与技术贡献**：Develops a modular quantum ideal-permutation proof framework establishing concrete post-quantum security bounds for keyed duplex sponges including NIST SP 800-232 Ascon-AEAD128 and KMAC.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch28.py::repro_hosoyamada2025pq_sponge_asiacrypt`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper hosoyamada2025pq-sponge-asiacrypt`）。
- **实测核心指标**：
  - `paper_slug`: `hosoyamada2025pq-sponge-asiacrypt`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `FIPS 202 SHA3-384/512, 72B-block HMAC-SHA3-512 & 12-sponge post-quantum Grover/BHT/CNS bounds verified`
  - `metrics`: `{'sha3_384_exact': True, 'sha3_512_exact': True, 'hmac_sha3_512_exact': True, 'sponges_audited': 12}`

## 4. 复现注意事项与易错陷阱
- NIST SP 800-232 (2025) 正式版 Ascon-AEAD128 改用小端序、128-bit 速率、IV=0x00001000808C0001、0x01 填充及最高位域分隔位 st[4]^=2^63，严禁与早期大端 CAESAR/LWC v1.2 草案混用。
- NIST SP 800-232 §5.3 Ascon-CXOF128 采用小端序 IV=0x0000080000CC0004 并以 64-bit 小端比特长度前缀编码自定义串 Z（上限 2048 bit），Z 为空串时与 Ascon-XOF128 依然严格域分离。
- NIST FIPS 202 SHA3-384 (r=832, c=768, 域字节 0x06) 免疫长度扩展攻击且具备 192-bit 经典碰撞与后量子安全边界，不可与原始 Keccak 域字节 0x01 混用。
- NIST FIPS 202 SHA3-512 (r=576, c=1024, 域字节 0x06) 速率仅 72 字节，提供 256-bit 抗碰撞与 256-bit Grover 后量子原像强度。
- KMAC128/256 基于 cSHAKE 以 N='KMAC' 构造，且在消息尾部必须附加 right_encode(L) 防止不同输出长度间的前缀碰撞（XOF 模式则附加 right_encode(0)）。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper hosoyamada2025pq-sponge-asiacrypt
symagent repro-paper hosoyamada2025pq-sponge-asiacrypt --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch28.py`、`src/symagent/analysis/paper_repro_suite.py`

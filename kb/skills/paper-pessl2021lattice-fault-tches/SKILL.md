---
name: paper-pessl2021lattice-fault-tches
description: "Paper reproduction playbook for Peter Pessl, Lukas Prokop (2021, pessl2021lattice-fault-tches) - Fault Attacks on CCA-secure Lattice KEMs"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SHA3, SHAKE128, SHAKE256, HMAC-SHA512-256, post-quantum-fault, pessl2021lattice-fault-tches]
---

# 论文复现指南：Fault Attacks on CCA-secure Lattice KEMs（2021）

## 1. 论文信息与边界声明
- **论文**：Peter Pessl, Lukas Prokop, *"Fault Attacks on CCA-secure Lattice KEMs"*（IACR TCHES 2021(2)，2021；库内 slug `pessl2021lattice-fault-tches`）。
- **原始链接**：https://doi.org/10.46586/tches.v2021.i2.37-60
- **关联算法**：`sha3`, `shake128`, `shake256`, `hmac-sha512-256`｜分类：`post-quantum-fault`。
- **严格边界**：实证 Fujisaki-Okamoto 哈希重加密校验捕获 100/100 单比特密文故障，刻画跳过校验点的故障威胁模型。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Demonstrates single-fault key-recovery attacks against Fujisaki-Okamoto CCA-secure lattice KEM decapsulation bypassing symmetric re-encryption and hash-equality verification checks.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch32.py::_repro_pessl2021lattice_fault`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper pessl2021lattice-fault-tches`）。
- **实测核心指标**：
  - `verified`: `True`
  - `fo_hash_check_catches_1bit_faults`: `100`

## 4. 复现注意事项与易错陷阱
- SHAKE128 (NIST FIPS 202) 吸收速率 168 字节、容量 256-bit、域分隔字节 0x1F，与 SHAKE256 (136B 速率) 及 SHA3-256 (0x06 域字节) 严格区分，截短输出 d 比特时抗碰撞强度为 min(d/2, 128)。
- SHAKE128/256 (FIPS 202) 域分隔字节为 0x1F（4-bit 后缀 1111 + pad10*1），不可与 SHA3-256 的 0x06 或原始 Keccak 的 0x01 混淆；短输出截断会等比例降低抗碰撞界。
- FIPS 180-4 + RFC 2104 HMAC-SHA-512/256 底层块长 128B、抗长度扩展且在 64-bit CPU 上快于 SHA-256。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper pessl2021lattice-fault-tches
symagent repro-paper pessl2021lattice-fault-tches --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch32.py`、`src/symagent/analysis/paper_repro_suite.py`

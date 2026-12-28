---
name: paper-bertoni2015shake128-fips202
description: "Paper reproduction playbook for Guido Bertoni, Joan Daemen, Michaël Peeters, Gilles Van Assche (2015, bertoni2015shake128-fips202) - SHAKE128 Extendable-Output Function: Sponge Capacity and Indifferentiability Analysis"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SHAKE128, SHAKE256, SHA3, hash-xof, bertoni2015shake128-fips202]
---

# 论文复现指南：SHAKE128 Extendable-Output Function: Sponge Capacity and Indifferentiability Analysis（2015）

## 1. 论文信息与边界声明
- **论文**：Guido Bertoni, Joan Daemen, Michaël Peeters, Gilles Van Assche, *"SHAKE128 Extendable-Output Function: Sponge Capacity and Indifferentiability Analysis"*（NIST FIPS PUB 202 (2015)，2015；库内 slug `bertoni2015shake128-fips202`）。
- **原始链接**：https://csrc.nist.gov/pubs/fips/202/final
- **关联算法**：`shake128`, `shake256`, `sha3`｜分类：`hash-xof`。
- **严格边界**：Bit-exact NIST FIPS 202 SHAKE128 verification vs hashlib.shake_128.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch24.py::repro_bertoni2015shake128_fips202`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper bertoni2015shake128-fips202`）。
- **实测核心指标**：
  - `paper_slug`: `bertoni2015shake128-fips202`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `NIST FIPS 202 SHAKE128 matches hashlib.shake_128 bit-exact on empty & 'abc'`
  - `metrics`: `{'empty_prefix': '7f9c2ba4e88f827d', 'abc_prefix': '5881092dd818bf5c'}`

## 4. 复现注意事项与易错陷阱
- SHAKE128 (NIST FIPS 202) 吸收速率 168 字节、容量 256-bit、域分隔字节 0x1F，与 SHAKE256 (136B 速率) 及 SHA3-256 (0x06 域字节) 严格区分，截短输出 d 比特时抗碰撞强度为 min(d/2, 128)。
- SHAKE128/256 (FIPS 202) 域分隔字节为 0x1F（4-bit 后缀 1111 + pad10*1），不可与 SHA3-256 的 0x06 或原始 Keccak 的 0x01 混淆；短输出截断会等比例降低抗碰撞界。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper bertoni2015shake128-fips202
symagent repro-paper bertoni2015shake128-fips202 --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch24.py`、`src/symagent/analysis/paper_repro_suite.py`

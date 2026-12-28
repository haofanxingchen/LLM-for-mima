---
name: paper-dworkin2015fips202-shake
description: "Paper reproduction playbook for Morris Dworkin (2015, dworkin2015fips202-shake) - FIPS PUB 202: SHA-3 Standard: Permutation-Based Hash and Extendable-Output Functions (SHAKE128/256)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SHAKE256, 1.3-K, dworkin2015fips202-shake]
---

# 论文复现指南：FIPS PUB 202: SHA-3 Standard: Permutation-Based Hash and Extendable-Output Functions (SHAKE128/256)（2015）

## 1. 论文信息与边界声明
- **论文**：Morris Dworkin, *"FIPS PUB 202: SHA-3 Standard: Permutation-Based Hash and Extendable-Output Functions (SHAKE128/256)"*（NIST FIPS PUB 202，2015；库内 slug `dworkin2015fips202-shake`）。
- **原始链接**：https://doi.org/10.6028/NIST.FIPS.202
- **关联算法**：`shake256`｜分类：`1.3-K`。
- **严格边界**：Cross-verifies pure-Python SHAKE128 (64B) and SHAKE256 (128B) XOF outputs bit-for-bit against hashlib.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Standardizes SHA3-224/256/384/512 and the two sponge-based extendable-output functions SHAKE128 and SHAKE256 with domain suffix 1111.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch21.py::repro_dworkin2015fips202_shake`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.003s`（命令：`symagent repro-paper dworkin2015fips202-shake`）。
- **实测核心指标**：
  - `shake128_64b_exact`: `True`
  - `shake256_128b_exact`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- SHAKE128/256 (FIPS 202) 域分隔字节为 0x1F（4-bit 后缀 1111 + pad10*1），不可与 SHA3-256 的 0x06 或原始 Keccak 的 0x01 混淆；短输出截断会等比例降低抗碰撞界。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper dworkin2015fips202-shake
symagent repro-paper dworkin2015fips202-shake --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch21.py`、`src/symagent/analysis/paper_repro_suite.py`

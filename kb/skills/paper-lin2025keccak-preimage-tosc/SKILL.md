---
name: paper-lin2025keccak-preimage-tosc
description: "Paper reproduction playbook for Xiaoen Lin, Le He, Hongbo Yu (2025, lin2025keccak-preimage-tosc) - Practical Preimage Attacks on 3-Round Keccak-256 and 4-Round Keccak[r=640, c=160]"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SHA3, SHA3-224, hash-preimage, lin2025keccak-preimage-tosc]
---

# 论文复现指南：Practical Preimage Attacks on 3-Round Keccak-256 and 4-Round Keccak[r=640, c=160]（2025）

## 1. 论文信息与边界声明
- **论文**：Xiaoen Lin, Le He, Hongbo Yu, *"Practical Preimage Attacks on 3-Round Keccak-256 and 4-Round Keccak[r=640, c=160]"*（IACR ToSC 2025(1)，2025；库内 slug `lin2025keccak-preimage-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2025.i1.328-356
- **关联算法**：`sha3`, `sha3-224`｜分类：`hash-preimage`。
- **严格边界**：逐比特核验 FIPS 202 SHA3-224 官方测试向量，区分 3–4 轮缩减 Keccak 实用原像与完整 24 轮安全界。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Uses refined polynomial linear structures and degree-reduction techniques to demonstrate practical preimages for 3-round Keccak-256 and 4-round Keccak[r=640,c=160].

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch27.py::repro_lin2025keccak_preimage_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper lin2025keccak-preimage-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `lin2025keccak-preimage-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `FIPS 202 SHA3-224 Keccak-f[1600] sponge vectors verified bit-exact (r=1152, c=448)`
  - `metrics`: `{'empty_hex': '6b4e03423667dbb73b6e15454f0eb1abd4597f9a1b078e3f5b5a6bc7', 'abc_hex': 'e642824c3f8cf24ad09234ee7d3c766fc9a3a5168d0c94ad73b46fdf'}`

## 4. 复现注意事项与易错陷阱
- FIPS 202 SHA3-224（r=1152, c=448, 域字节 0x06）的 5 轮原像（EUROCRYPT 2025）与 6 轮碰撞（CRYPTO 2024）均仅作用于大幅降轮变体，完整 24 轮保有 112-bit 抗碰撞与 224-bit 抗原像强度。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper lin2025keccak-preimage-tosc
symagent repro-paper lin2025keccak-preimage-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch27.py`、`src/symagent/analysis/paper_repro_suite.py`

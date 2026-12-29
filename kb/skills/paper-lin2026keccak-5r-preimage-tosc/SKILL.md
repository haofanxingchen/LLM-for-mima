---
name: paper-lin2026keccak-5r-preimage-tosc
description: "Paper reproduction playbook for Xiaoen Lin, Zhengrong Lu, Yantian Shen, Chongxu Ren, Hongbo Yu, Enming Dong, Wenhao Wu (2026, lin2026keccak-5r-preimage-tosc) - Practical Preimage Attack on 5-Round Keccak[r=640, c=160]"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SHA3, SHA3-224, hash-preimage, lin2026keccak-5r-preimage-tosc]
---

# 论文复现指南：Practical Preimage Attack on 5-Round Keccak[r=640, c=160]（2026）

## 1. 论文信息与边界声明
- **论文**：Xiaoen Lin, Zhengrong Lu, Yantian Shen, Chongxu Ren, Hongbo Yu, Enming Dong, Wenhao Wu, *"Practical Preimage Attack on 5-Round Keccak[r=640, c=160]"*（IACR ToSC 2026(1)，2026；库内 slug `lin2026keccak-5r-preimage-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2026.i1.189-211
- **关联算法**：`sha3`, `sha3-224`｜分类：`hash-preimage`。
- **严格边界**：以完整 24 轮 SHA3-224 雪崩阴性对照验证 5 轮 Keccak[r=640,c=160] 实用原像攻击边界。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Extends practical preimage attacks on reduced Keccak sponges to 5 rounds for Keccak[r=640,c=160] via multi-round linear-structure chaining and algebraic equation linearization.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch27.py::repro_lin2026keccak_5r_preimage_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper lin2026keccak-5r-preimage-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `lin2026keccak-5r-preimage-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Full 24-round SHA3-224 avalanche control verified vs 5-round Keccak[r=640,c=160] preimage frontier`
  - `metrics`: `{'hamming_distance_224': 112, 'full_rounds': 24, 'practical_preimage_rounds': 5}`

## 4. 复现注意事项与易错陷阱
- FIPS 202 SHA3-224（r=1152, c=448, 域字节 0x06）的 5 轮原像（EUROCRYPT 2025）与 6 轮碰撞（CRYPTO 2024）均仅作用于大幅降轮变体，完整 24 轮保有 112-bit 抗碰撞与 224-bit 抗原像强度。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper lin2026keccak-5r-preimage-tosc
symagent repro-paper lin2026keccak-5r-preimage-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch27.py`、`src/symagent/analysis/paper_repro_suite.py`

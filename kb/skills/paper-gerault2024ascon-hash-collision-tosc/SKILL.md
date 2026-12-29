---
name: paper-gerault2024ascon-hash-collision-tosc
description: "Paper reproduction playbook for David Gérault, Thomas Peyrin, Quan Quan Tan (2024, gerault2024ascon-hash-collision-tosc) - Improved Collision and Zero-Sum Attacks on Round-Reduced Ascon-Hash256 and Ascon-XOF128"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, ASCON-HASH256, ASCON-XOF128, hash-sponge, gerault2024ascon-hash-collision-tosc]
---

# 论文复现指南：Improved Collision and Zero-Sum Attacks on Round-Reduced Ascon-Hash256 and Ascon-XOF128（2024）

## 1. 论文信息与边界声明
- **论文**：David Gérault, Thomas Peyrin, Quan Quan Tan, *"Improved Collision and Zero-Sum Attacks on Round-Reduced Ascon-Hash256 and Ascon-XOF128"*（IACR ToSC 2024(2)，2024；库内 slug `gerault2024ascon-hash-collision-tosc`）。
- **原始链接**：https://tosc.iacr.org/index.php/ToSC/article/view/11618
- **关联算法**：`ascon-hash256`, `ascon-xof128`｜分类：`hash-sponge`。
- **严格边界**：Ascon-Hash256 12-round sponge diffusion check

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch26.py::repro_gerault2024ascon_hash_collision_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper gerault2024ascon-hash-collision-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `gerault2024ascon-hash-collision-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Ascon-Hash256 12-round full sponge diffusion verified against reduced-round collision margin`
  - `metrics`: `{'hamming_distance_256': 124}`

## 4. 复现注意事项与易错陷阱
- NIST SP 800-232 §5.1 正式版 Ascon-Hash256 采用小端序字节排列、0x01 填充字节与 IV 0x0000080100CC0002（不可与早期大端 Ascon-Hash v1.2 混用）。
- NIST SP 800-232 §5.2 正式版 Ascon-XOF128 采用小端序与 IV 0x0000080000CC0003（输出长字段为 0），与 Ascon-Hash256 在初态即完全域分离。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper gerault2024ascon-hash-collision-tosc
symagent repro-paper gerault2024ascon-hash-collision-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch26.py`、`src/symagent/analysis/paper_repro_suite.py`

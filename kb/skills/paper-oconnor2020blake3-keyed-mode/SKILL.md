---
name: paper-oconnor2020blake3-keyed-mode
description: "Paper reproduction playbook for Jack O'Connor, Jean-Philippe Aumasson, Samuel Neves, Zooko Wilcox-O'Hearn (2020, oconnor2020blake3-keyed-mode) - BLAKE3 Keyed Hashing Mode: Single-Pass Merkle PRF Security Without HMAC Overhead"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, BLAKE3-KEYED, BLAKE3, mac-mode, oconnor2020blake3-keyed-mode]
---

# 论文复现指南：BLAKE3 Keyed Hashing Mode: Single-Pass Merkle PRF Security Without HMAC Overhead（2020）

## 1. 论文信息与边界声明
- **论文**：Jack O'Connor, Jean-Philippe Aumasson, Samuel Neves, Zooko Wilcox-O'Hearn, *"BLAKE3 Keyed Hashing Mode: Single-Pass Merkle PRF Security Without HMAC Overhead"*（BLAKE3 Technical Specification §2.2 (Keyed Mode)，2020；库内 slug `oconnor2020blake3-keyed-mode`）。
- **原始链接**：https://github.com/BLAKE3-team/BLAKE3-specs/blob/master/blake3.pdf#keyed
- **关联算法**：`blake3-keyed`, `blake3`｜分类：`mac-mode`。
- **严格边界**：BLAKE3 official KEYED_HASH vectors

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch26.py::repro_oconnor2020blake3_keyed_mode`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper oconnor2020blake3-keyed-mode`）。
- **实测核心指标**：
  - `paper_slug`: `oconnor2020blake3-keyed-mode`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `BLAKE3 official KEYED_HASH mode empty & 3-byte test_vectors.json verified bit-exact`
  - `metrics`: `{'d0': '92b2b75604ed3c761f9d6f62392c8a9227ad0ea3f09573e783f1498a4ed60d26'}`

## 4. 复现注意事项与易错陷阱
- BLAKE3-Keyed 模式必须将 32 字节密钥按小端 8 字直接载入链值，并在所有叶块、父节点与根节点压缩标志中置位 KEYED_HASH (1<<4)。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper oconnor2020blake3-keyed-mode
symagent repro-paper oconnor2020blake3-keyed-mode --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch26.py`、`src/symagent/analysis/paper_repro_suite.py`

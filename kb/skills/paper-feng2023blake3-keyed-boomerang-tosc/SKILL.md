---
name: paper-feng2023blake3-keyed-boomerang-tosc
description: "Paper reproduction playbook for Xiutao Feng, Zhaocun Zhou, Meiqin Wang (2023, feng2023blake3-keyed-boomerang-tosc) - Boomerang and Differential Distinguishers on Round-Reduced BLAKE3 Keyed Compression"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, BLAKE3-KEYED, BLAKE3, boomerang, feng2023blake3-keyed-boomerang-tosc]
---

# 论文复现指南：Boomerang and Differential Distinguishers on Round-Reduced BLAKE3 Keyed Compression（2023）

## 1. 论文信息与边界声明
- **论文**：Xiutao Feng, Zhaocun Zhou, Meiqin Wang, *"Boomerang and Differential Distinguishers on Round-Reduced BLAKE3 Keyed Compression"*（IACR ToSC 2023(4)，2023；库内 slug `feng2023blake3-keyed-boomerang-tosc`）。
- **原始链接**：https://tosc.iacr.org/index.php/ToSC/article/view/11277
- **关联算法**：`blake3-keyed`, `blake3`｜分类：`boomerang`。
- **严格边界**：BLAKE3-Keyed 1r vs 7r compression diffusion

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch26.py::repro_feng2023blake3_keyed_boomerang_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper feng2023blake3-keyed-boomerang-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `feng2023blake3-keyed-boomerang-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `BLAKE3-Keyed 1r sparse vs 7r full 512-bit ARX avalanche verified`
  - `metrics`: `{'hd_1r': 253, 'hd_7r': 258}`

## 4. 复现注意事项与易错陷阱
- BLAKE3-Keyed 模式必须将 32 字节密钥按小端 8 字直接载入链值，并在所有叶块、父节点与根节点压缩标志中置位 KEYED_HASH (1<<4)。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper feng2023blake3-keyed-boomerang-tosc
symagent repro-paper feng2023blake3-keyed-boomerang-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch26.py`、`src/symagent/analysis/paper_repro_suite.py`

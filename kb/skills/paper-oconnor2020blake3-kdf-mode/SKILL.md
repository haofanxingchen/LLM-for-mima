---
name: paper-oconnor2020blake3-kdf-mode
description: "Paper reproduction playbook for Jack O'Connor, Jean-Philippe Aumasson, Samuel Neves, Zooko Wilcox-O'Hearn (2020, oconnor2020blake3-kdf-mode) - BLAKE3 Derive-Key Mode: Two-Stage Domain-Separated Key Derivation over Merkle Trees"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, BLAKE3-KDF, BLAKE3, kdf-mode, oconnor2020blake3-kdf-mode]
---

# 论文复现指南：BLAKE3 Derive-Key Mode: Two-Stage Domain-Separated Key Derivation over Merkle Trees（2020）

## 1. 论文信息与边界声明
- **论文**：Jack O'Connor, Jean-Philippe Aumasson, Samuel Neves, Zooko Wilcox-O'Hearn, *"BLAKE3 Derive-Key Mode: Two-Stage Domain-Separated Key Derivation over Merkle Trees"*（BLAKE3 Technical Specification §2.2 (KDF Mode)，2020；库内 slug `oconnor2020blake3-kdf-mode`）。
- **原始链接**：https://github.com/BLAKE3-team/BLAKE3-specs/blob/master/blake3.pdf#derive-key
- **关联算法**：`blake3-kdf`, `blake3`｜分类：`kdf-mode`。
- **严格边界**：BLAKE3 official derive_key KDF vectors

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch26.py::repro_oconnor2020blake3_kdf_mode`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper oconnor2020blake3-kdf-mode`）。
- **实测核心指标**：
  - `paper_slug`: `oconnor2020blake3-kdf-mode`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `BLAKE3 official derive_key two-stage context/material domain separation verified bit-exact`
  - `metrics`: `{'d0': '2cc39783c223154fea8dfb7c1b1660f2ac2dcbd1c1de8277b0b0dd39b7e50d7d'}`

## 4. 复现注意事项与易错陷阱
- BLAKE3 derive_key 必须严格分两阶段执行：先用 DERIVE_KEY_CONTEXT (1<<5) 对上下文串生成 32B 上下文密钥，再用 DERIVE_KEY_MATERIAL (1<<6) 压缩输入密钥材料。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper oconnor2020blake3-kdf-mode
symagent repro-paper oconnor2020blake3-kdf-mode --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch26.py`、`src/symagent/analysis/paper_repro_suite.py`

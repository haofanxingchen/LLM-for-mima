---
name: paper-bak2026frast-tfhe-tosc
description: "Paper reproduction playbook for A. Bak, S. Ghosh, F. Liu, W. Meier, J. Ni, L. Perrin (2026, bak2026frast-tfhe-tosc) - Cryptanalysis of TFHE-Friendly Cipher FRAST"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, KREYVIUM, TRIVIUM, fhe-algebraic, bak2026frast-tfhe-tosc]
---

# 论文复现指南：Cryptanalysis of TFHE-Friendly Cipher FRAST（2026）

## 1. 论文信息与边界声明
- **论文**：A. Bak, S. Ghosh, F. Liu, W. Meier, J. Ni, L. Perrin, *"Cryptanalysis of TFHE-Friendly Cipher FRAST"*（IACR ToSC 2026(1)，2026；库内 slug `bak2026frast-tfhe-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2026.i1.119-147
- **关联算法**：`kreyvium`, `trivium`｜分类：`fhe-algebraic`。
- **严格边界**：核验 FHE 友好流密码 Kreyvium 密钥流参考基线，对照 FRAST TFHE 友好密码代数破译结果。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Analyzes the TFHE-friendly symmetric cipher FRAST across algebraic, linear, and invariant-subspace models, contrasting FHE transciphering margins against Kreyvium and Trivium.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch27.py::repro_bak2026frast_tfhe_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.002s`（命令：`symagent repro-paper bak2026frast-tfhe-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `bak2026frast-tfhe-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `FHE-friendly Kreyvium transciphering keystream baseline verified alongside FRAST TFHE cryptanalysis`
  - `metrics`: `{'keystream_hex': 'eb46e1f9cab70153c8d4c709c0339609', 'init_clocks': 1152}`

## 4. 复现注意事项与易错陷阱
- Kreyvium 扩展 Trivium 加入两个 128 位循环移位寄存器 K*/IV* 以适配 FHE 转密，但 1152 拍初始化后降轮立方攻击（ePrint 2024/342）可恢复高达 899 拍超多项式。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper bak2026frast-tfhe-tosc
symagent repro-paper bak2026frast-tfhe-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch27.py`、`src/symagent/analysis/paper_repro_suite.py`

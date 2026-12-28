---
name: paper-barianted2023rescue-xlix-alg
description: "Paper reproduction playbook for Augustin Bariant, Aurélien Boeuf, Axel Lemoine, Irati Manterola Ayala, Morten Øygarden, Léo Perrin, Håvard Raddum (2023, barianted2023rescue-xlix-alg) - FreeLunch and Groebner Basis Cryptanalysis of Rescue-XLIX and Marvellous Family"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, RESCUE-XLIX, RESCUE-PRIME, GRIFFIN, 1.3-F, barianted2023rescue-xlix-alg]
---

# 论文复现指南：FreeLunch and Groebner Basis Cryptanalysis of Rescue-XLIX and Marvellous Family（2023）

## 1. 论文信息与边界声明
- **论文**：Augustin Bariant, Aurélien Boeuf, Axel Lemoine, Irati Manterola Ayala, Morten Øygarden, Léo Perrin, Håvard Raddum, *"FreeLunch and Groebner Basis Cryptanalysis of Rescue-XLIX and Marvellous Family"*（IACR ePrint 2023/1045，2023；库内 slug `barianted2023rescue-xlix-alg`）。
- **原始链接**：https://eprint.iacr.org/2023/1045
- **关联算法**：`rescue-xlix`, `rescue-prime`, `griffin`｜分类：`1.3-F`。
- **严格边界**：Verifies exact Goldilocks x^7 / x^(1/7) inverse exponent saturation and AO FreeLunch matrix.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch23.py::repro_barianted2023rescue_xlix_alg`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.009s`（命令：`symagent repro-paper barianted2023rescue-xlix-alg`）。
- **实测核心指标**：
  - `paper_slug`: `barianted2023rescue-xlix-alg`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Rescue-XLIX exact x^7 / x^(1/7) Goldilocks inverse exponent & AO FreeLunch matrix verified`
  - `metrics`: `{'alpha_inv_bits': 64}`

## 4. 复现注意事项与易错陷阱
- Rescue-XLIX (ePrint 2020/1143 / Polygon Miden) 在 Goldilocks 素域上每轮交替执行正向幂盒 x^7 与逆向幂盒 x^{1/7} 配 4×4 Cauchy MDS，轮常量须由 SHAKE256 绑定域参数确定性派生以防弱常数攻击。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper barianted2023rescue-xlix-alg
symagent repro-paper barianted2023rescue-xlix-alg --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch23.py`、`src/symagent/analysis/paper_repro_suite.py`

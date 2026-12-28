---
name: paper-adeli2019lilliput-tbc
description: "Paper reproduction playbook for Alexandre Adomnicai, Thierry P. Berger, Christophe Clavier, Julien Francq, Paul Huynh, Marine Minier, Gaël Thomas (2019, adeli2019lilliput-tbc) - Lilliput-AE: A Tweakable Block Cipher Mode Built on Lilliput EGFN (NIST LWC)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, LILLIPUT, 1.1-K, adeli2019lilliput-tbc]
---

# 论文复现指南：Lilliput-AE: A Tweakable Block Cipher Mode Built on Lilliput EGFN (NIST LWC)（2019）

## 1. 论文信息与边界声明
- **论文**：Alexandre Adomnicai, Thierry P. Berger, Christophe Clavier, Julien Francq, Paul Huynh, Marine Minier, Gaël Thomas, *"Lilliput-AE: A Tweakable Block Cipher Mode Built on Lilliput EGFN (NIST LWC)"*（IACR ePrint 2019/627，2019；库内 slug `adeli2019lilliput-tbc`）。
- **原始链接**：https://eprint.iacr.org/2019/627
- **关联算法**：`lilliput`｜分类：`1.1-K`。
- **严格边界**：Verifies Lilliput 16-nibble permutation bijectivity and 4-LFSR key schedule sensitivity.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch23.py::repro_adeli2019lilliput_tbc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper adeli2019lilliput-tbc`）。
- **实测核心指标**：
  - `paper_slug`: `adeli2019lilliput-tbc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Lilliput EGFN permutation bijectivity & 4-LFSR key schedule sensitivity verified`
  - `metrics`: `{'pi_bijective': True}`

## 4. 复现注意事项与易错陷阱
- Lilliput-64/80 (AfricaCrypt 2015) 为 30 轮 16 半字节 EGFN（末轮省略半字节置换 π），其非线性+线性更新层仅修改高 8 半字节从而天然自对合，且 4-bit S 盒达成最优 BCT=6 / FBCT=4 / DLCT=4。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper adeli2019lilliput-tbc
symagent repro-paper adeli2019lilliput-tbc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch23.py`、`src/symagent/analysis/paper_repro_suite.py`

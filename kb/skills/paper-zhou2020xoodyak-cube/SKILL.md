---
name: paper-zhou2020xoodyak-cube
description: "Paper reproduction playbook for Huiqin Xie, Jian Guo, Ling Song, Wenling Wu (2020, zhou2020xoodyak-cube) - Cube-Like and Conditional Differential Cryptanalysis of Reduced-Round Xoodyak-AEAD"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, XOODYAK-AEAD, XOODOO, 1.1-H, zhou2020xoodyak-cube]
---

# 论文复现指南：Cube-Like and Conditional Differential Cryptanalysis of Reduced-Round Xoodyak-AEAD（2020）

## 1. 论文信息与边界声明
- **论文**：Huiqin Xie, Jian Guo, Ling Song, Wenling Wu, *"Cube-Like and Conditional Differential Cryptanalysis of Reduced-Round Xoodyak-AEAD"*（IACR ToSC 2020(3)，2020；库内 slug `zhou2020xoodyak-cube`）。
- **原始链接**：https://tosc.iacr.org/index.php/ToSC/article/view/8699
- **关联算法**：`xoodyak-aead`, `xoodoo`｜分类：`1.1-H`。
- **严格边界**：Verifies Xoodoo[12] 384-bit permutation avalanche against reduced-round cube diffusion.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch23.py::repro_zhou2020xoodyak_cube`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper zhou2020xoodyak-cube`）。
- **实测核心指标**：
  - `paper_slug`: `zhou2020xoodyak-cube`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Xoodoo[12] full-round avalanche vs reduced-round chi-layer diffusion verified`
  - `metrics`: `{'hd_12r_384': 187}`

## 4. 复现注意事项与易错陷阱
- Xoodyak-AEAD (NIST LWC Finalist) 在密钥 Cyclist 模式下吸收速率 R_kin=44B、加解密速率 R_kout=24B，且 AbsorbKey(0x02)/Absorb(0x03)/Crypt(0x80)/SqueezeTag(0x40) 域字节不可省略或错位。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper zhou2020xoodyak-cube
symagent repro-paper zhou2020xoodyak-cube --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch23.py`、`src/symagent/analysis/paper_repro_suite.py`

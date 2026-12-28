---
name: paper-yang2017lilliput-id
description: "Paper reproduction playbook for Qianqian Yang, Lei Hu, Siwei Sun, Ling Song (2017, yang2017lilliput-id) - Impossible-Differential and Meet-in-the-Middle Cryptanalysis of Reduced-Round Lilliput"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, LILLIPUT, 1.1-B, yang2017lilliput-id]
---

# 论文复现指南：Impossible-Differential and Meet-in-the-Middle Cryptanalysis of Reduced-Round Lilliput（2017）

## 1. 论文信息与边界声明
- **论文**：Qianqian Yang, Lei Hu, Siwei Sun, Ling Song, *"Impossible-Differential and Meet-in-the-Middle Cryptanalysis of Reduced-Round Lilliput"*（IACR ePrint 2017/835，2017；库内 slug `yang2017lilliput-id`）。
- **原始链接**：https://eprint.iacr.org/2017/835
- **关联算法**：`lilliput`｜分类：`1.1-B`。
- **严格边界**：Verifies Lilliput EGFN 1-round nibble structural propagation and full 30-round diffusion.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch23.py::repro_yang2017lilliput_id`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper yang2017lilliput-id`）。
- **实测核心指标**：
  - `paper_slug`: `yang2017lilliput-id`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Lilliput EGFN 1-round structural nibble propagation & 30r full diffusion verified`
  - `metrics`: `{'hd_30r_64': 25}`

## 4. 复现注意事项与易错陷阱
- Lilliput-64/80 (AfricaCrypt 2015) 为 30 轮 16 半字节 EGFN（末轮省略半字节置换 π），其非线性+线性更新层仅修改高 8 半字节从而天然自对合，且 4-bit S 盒达成最优 BCT=6 / FBCT=4 / DLCT=4。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper yang2017lilliput-id
symagent repro-paper yang2017lilliput-id --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch23.py`、`src/symagent/analysis/paper_repro_suite.py`

---
name: paper-berger2015lilliput-africacrypt
description: "Paper reproduction playbook for Thierry P. Berger, Julien Francq, Marine Minier, Gaël Thomas (2015, berger2015lilliput-africacrypt) - The Lilliput Block Cipher: A 64-Bit Extended Generalized Feistel Network"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, LILLIPUT, 1.1-K, berger2015lilliput-africacrypt]
---

# 论文复现指南：The Lilliput Block Cipher: A 64-Bit Extended Generalized Feistel Network（2015）

## 1. 论文信息与边界声明
- **论文**：Thierry P. Berger, Julien Francq, Marine Minier, Gaël Thomas, *"The Lilliput Block Cipher: A 64-Bit Extended Generalized Feistel Network"*（AfricaCrypt 2015 (LNCS 9069)，2015；库内 slug `berger2015lilliput-africacrypt`）。
- **原始链接**：https://doi.org/10.1007/978-3-319-20550-2_3
- **关联算法**：`lilliput`｜分类：`1.1-K`。
- **严格边界**：Verifies 30-round Lilliput-64/80 EGFN round-trip and optimal 4-bit S-box (DU=4, BCT=6, FBCT=4, DLCT=4).

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch23.py::repro_berger2015lilliput_africacrypt`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper berger2015lilliput-africacrypt`）。
- **实测核心指标**：
  - `paper_slug`: `berger2015lilliput-africacrypt`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Lilliput-64/80 30r EGFN round-trip & optimal S-box (DU=4, BCT=6, FBCT=4, DLCT=4) verified`
  - `metrics`: `{'bct': 6, 'fbct': 4, 'dlct': 4}`

## 4. 复现注意事项与易错陷阱
- Lilliput-64/80 (AfricaCrypt 2015) 为 30 轮 16 半字节 EGFN（末轮省略半字节置换 π），其非线性+线性更新层仅修改高 8 半字节从而天然自对合，且 4-bit S 盒达成最优 BCT=6 / FBCT=4 / DLCT=4。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper berger2015lilliput-africacrypt
symagent repro-paper berger2015lilliput-africacrypt --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch23.py`、`src/symagent/analysis/paper_repro_suite.py`

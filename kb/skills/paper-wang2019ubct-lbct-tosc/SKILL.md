---
name: paper-wang2019ubct-lbct-tosc
description: "Paper reproduction playbook for Haoyang Wang, Thomas Peyrin (2019, wang2019ubct-lbct-tosc) - Modeling Boomerang Switches via Upper and Lower Boomerang Connectivity Tables (UBCT/LBCT)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, SKINNY, PRESENT, LILLIPUT, MIBS, 1.1-E, wang2019ubct-lbct-tosc]
---

# 论文复现指南：Modeling Boomerang Switches via Upper and Lower Boomerang Connectivity Tables (UBCT/LBCT)（2019）

## 1. 论文信息与边界声明
- **论文**：Haoyang Wang, Thomas Peyrin, *"Modeling Boomerang Switches via Upper and Lower Boomerang Connectivity Tables (UBCT/LBCT)"*（IACR ToSC 2019(1)，2019；库内 slug `wang2019ubct-lbct-tosc`）。
- **原始链接**：https://tosc.iacr.org/index.php/ToSC/article/view/8316
- **关联算法**：`aes`, `skinny`, `present`, `lilliput`, `mibs`｜分类：`1.1-E`。
- **严格边界**：Exhaustively proves exact UBCT and LBCT sum-to-BCT mathematical invariants on Lilliput S-box.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch23.py::repro_wang2019ubct_lbct_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.004s`（命令：`symagent repro-paper wang2019ubct-lbct-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `wang2019ubct-lbct-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Exact UBCT/LBCT sum-to-BCT mathematical invariants verified on Lilliput S-box`
  - `metrics`: `{'fbct_uniformity': 4, 'ubct_nonzero': 256}`

## 4. 复现注意事项与易错陷阱
- Lilliput-64/80 (AfricaCrypt 2015) 为 30 轮 16 半字节 EGFN（末轮省略半字节置换 π），其非线性+线性更新层仅修改高 8 半字节从而天然自对合，且 4-bit S 盒达成最优 BCT=6 / FBCT=4 / DLCT=4。
- MIBS-64/80 (CANS 2009) 虽采用最优 4-bit S 盒与 8 半字节 BN=4 混合层，但 64-bit 分组受生日界限制且单密钥线性分析可达 18/32 轮，复现须严格区分 80-bit（右旋 19 位）与 64-bit（右旋 15 位）密钥调度。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper wang2019ubct-lbct-tosc
symagent repro-paper wang2019ubct-lbct-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch23.py`、`src/symagent/analysis/paper_repro_suite.py`

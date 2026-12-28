---
name: paper-boukerrou2020fbct-tosc
description: "Paper reproduction playbook for Houssem Boukerrou, Paul Huynh, Virginie Lallemand, Bimal Mandal, Marine Minier (2020, boukerrou2020fbct-tosc) - On the Feistel Counterpart of the Boomerang Connectivity Table (FBCT)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, MIBS, SM4, CAMELLIA, LBLOCK, TWINE, 1.1-E, boukerrou2020fbct-tosc]
---

# 论文复现指南：On the Feistel Counterpart of the Boomerang Connectivity Table (FBCT)（2020）

## 1. 论文信息与边界声明
- **论文**：Houssem Boukerrou, Paul Huynh, Virginie Lallemand, Bimal Mandal, Marine Minier, *"On the Feistel Counterpart of the Boomerang Connectivity Table (FBCT)"*（IACR ToSC 2020(1)，2020；库内 slug `boukerrou2020fbct-tosc`）。
- **原始链接**：https://tosc.iacr.org/index.php/ToSC/article/view/8562
- **关联算法**：`mibs`, `sm4`, `camellia`, `lblock`, `twine`｜分类：`1.1-E`。
- **严格边界**：Computes exact Feistel Boomerang Connectivity Table (FBCT) uniformity on MIBS 4-bit S-box.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch22.py::repro_boukerrou2020fbct_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.003s`（命令：`symagent repro-paper boukerrou2020fbct-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `boukerrou2020fbct-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Exact FBCT uniformity computed on MIBS 4-bit Feistel S-box`
  - `metrics`: `{'mibs_fbct_uniformity': 4, 'mibs_du': 4}`

## 4. 复现注意事项与易错陷阱
- MIBS-64/80 (CANS 2009) 虽采用最优 4-bit S 盒与 8 半字节 BN=4 混合层，但 64-bit 分组受生日界限制且单密钥线性分析可达 18/32 轮，复现须严格区分 80-bit（右旋 19 位）与 64-bit（右旋 15 位）密钥调度。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper boukerrou2020fbct-tosc
symagent repro-paper boukerrou2020fbct-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch22.py`、`src/symagent/analysis/paper_repro_suite.py`

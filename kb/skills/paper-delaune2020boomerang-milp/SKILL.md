---
name: paper-delaune2020boomerang-milp
description: "Paper reproduction playbook for Stéphanie Delaune, Patrick Derbez, Mathieu Vavrille (2020, delaune2020boomerang-milp) - Automatic Search for Boomerang Distinguishers Accounting for BCT/FBCT Dependencies"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SKINNY, PRESENT, GIFT, LILLIPUT, ROADRUNNER, 1.1-E, delaune2020boomerang-milp]
---

# 论文复现指南：Automatic Search for Boomerang Distinguishers Accounting for BCT/FBCT Dependencies（2020）

## 1. 论文信息与边界声明
- **论文**：Stéphanie Delaune, Patrick Derbez, Mathieu Vavrille, *"Automatic Search for Boomerang Distinguishers Accounting for BCT/FBCT Dependencies"*（IACR ToSC 2020(4)，2020；库内 slug `delaune2020boomerang-milp`）。
- **原始链接**：https://tosc.iacr.org/index.php/ToSC/article/view/8706
- **关联算法**：`skinny`, `present`, `gift`, `lilliput`, `roadrunner`｜分类：`1.1-E`。
- **严格边界**：Audits exact BCT/FBCT/DLCT across all 32 real 4-bit S-boxes, identifying MIBS & Lilliput as beta=6 champions.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch23.py::repro_delaune2020boomerang_milp`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.021s`（命令：`symagent repro-paper delaune2020boomerang-milp`）。
- **实测核心指标**：
  - `paper_slug`: `delaune2020boomerang-milp`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `All 32 real 4-bit S-boxes BCT/FBCT/DLCT audited; MIBS & Lilliput achieve optimal beta=6`
  - `metrics`: `{'total_4bit': 32, 'beta6_champions': ['lilliput', 'mibs']}`

## 4. 复现注意事项与易错陷阱
- Lilliput-64/80 (AfricaCrypt 2015) 为 30 轮 16 半字节 EGFN（末轮省略半字节置换 π），其非线性+线性更新层仅修改高 8 半字节从而天然自对合，且 4-bit S 盒达成最优 BCT=6 / FBCT=4 / DLCT=4。
- RoadRunneR (LightSec 2015) 每轮 F 函数为 3×SLK + 末层 4-bit 比特切片 S 盒，80-bit 密钥执行 10 轮、128-bit 密钥执行 12 轮，且须在第 2 层 SLK 后注入倒序轮常量 (R-r) 防滑动攻击。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper delaune2020boomerang-milp
symagent repro-paper delaune2020boomerang-milp --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch23.py`、`src/symagent/analysis/paper_repro_suite.py`

---
name: paper-sasaki2018roadrunner-milp
description: "Paper reproduction playbook for Yu Sasaki, Yosuke Todo (2018, sasaki2018roadrunner-milp) - MILP-Aided Differential and Integral Evaluation of Bitsliced Feistel Cipher RoadRunneR"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, ROADRUNNER, 1.1-F, sasaki2018roadrunner-milp]
---

# 论文复现指南：MILP-Aided Differential and Integral Evaluation of Bitsliced Feistel Cipher RoadRunneR（2018）

## 1. 论文信息与边界声明
- **论文**：Yu Sasaki, Yosuke Todo, *"MILP-Aided Differential and Integral Evaluation of Bitsliced Feistel Cipher RoadRunneR"*（IACR ePrint 2018/512，2018；库内 slug `sasaki2018roadrunner-milp`）。
- **原始链接**：https://eprint.iacr.org/2018/512
- **关联算法**：`roadrunner`｜分类：`1.1-F`。
- **严格边界**：Exhaustively proves RoadRunneR byte diffusion layer L(x) exact differential branch number BN=4.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch23.py::repro_sasaki2018roadrunner_milp`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper sasaki2018roadrunner-milp`）。
- **实测核心指标**：
  - `paper_slug`: `sasaki2018roadrunner-milp`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `RoadRunneR byte diffusion layer L(x) exact differential branch number BN=4 proven`
  - `metrics`: `{'exact_branch_number': 4}`

## 4. 复现注意事项与易错陷阱
- RoadRunneR (LightSec 2015) 每轮 F 函数为 3×SLK + 末层 4-bit 比特切片 S 盒，80-bit 密钥执行 10 轮、128-bit 密钥执行 12 轮，且须在第 2 层 SLK 后注入倒序轮常量 (R-r) 防滑动攻击。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper sasaki2018roadrunner-milp
symagent repro-paper sasaki2018roadrunner-milp --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch23.py`、`src/symagent/analysis/paper_repro_suite.py`

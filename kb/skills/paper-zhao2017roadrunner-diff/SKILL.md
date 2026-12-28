---
name: paper-zhao2017roadrunner-diff
description: "Paper reproduction playbook for Chunying Zhao, Meiqin Wang (2017, zhao2017roadrunner-diff) - Truncated Differential and Impossible-Differential Cryptanalysis of Reduced-Round RoadRunneR"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, ROADRUNNER, 1.1-A, zhao2017roadrunner-diff]
---

# 论文复现指南：Truncated Differential and Impossible-Differential Cryptanalysis of Reduced-Round RoadRunneR（2017）

## 1. 论文信息与边界声明
- **论文**：Chunying Zhao, Meiqin Wang, *"Truncated Differential and Impossible-Differential Cryptanalysis of Reduced-Round RoadRunneR"*（IACR ePrint 2017/254，2017；库内 slug `zhao2017roadrunner-diff`）。
- **原始链接**：https://eprint.iacr.org/2017/254
- **关联算法**：`roadrunner`｜分类：`1.1-A`。
- **严格边界**：Verifies RoadRunneR-64/80 1-round vs full 10-round differential avalanche diffusion.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch23.py::repro_zhao2017roadrunner_diff`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper zhao2017roadrunner-diff`）。
- **实测核心指标**：
  - `paper_slug`: `zhao2017roadrunner-diff`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `RoadRunneR-64/80 reduced-round vs full 10-round differential diffusion verified`
  - `metrics`: `{'hd_10r_64': 34}`

## 4. 复现注意事项与易错陷阱
- RoadRunneR (LightSec 2015) 每轮 F 函数为 3×SLK + 末层 4-bit 比特切片 S 盒，80-bit 密钥执行 10 轮、128-bit 密钥执行 12 轮，且须在第 2 层 SLK 后注入倒序轮常量 (R-r) 防滑动攻击。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper zhao2017roadrunner-diff
symagent repro-paper zhao2017roadrunner-diff --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch23.py`、`src/symagent/analysis/paper_repro_suite.py`

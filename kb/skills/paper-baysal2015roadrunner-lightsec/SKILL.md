---
name: paper-baysal2015roadrunner-lightsec
description: "Paper reproduction playbook for Adnan Baysal, Sühap Şahin (2015, baysal2015roadrunner-lightsec) - RoadRunneR: A Small and Fast Bitslice Block Cipher for Low-Cost 8-Bit Processors"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, ROADRUNNER, 1.1-K, baysal2015roadrunner-lightsec]
---

# 论文复现指南：RoadRunneR: A Small and Fast Bitslice Block Cipher for Low-Cost 8-Bit Processors（2015）

## 1. 论文信息与边界声明
- **论文**：Adnan Baysal, Sühap Şahin, *"RoadRunneR: A Small and Fast Bitslice Block Cipher for Low-Cost 8-Bit Processors"*（LightSec 2015 (LNCS 9542)，2015；库内 slug `baysal2015roadrunner-lightsec`）。
- **原始链接**：https://doi.org/10.1007/978-3-319-29078-2_5
- **关联算法**：`roadrunner`｜分类：`1.1-K`。
- **严格边界**：Verifies RoadRunneR-64/80 & 64/128 Feistel round-trip and optimal DU=4 bitsliced 4-bit S-box.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch23.py::repro_baysal2015roadrunner_lightsec`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.002s`（命令：`symagent repro-paper baysal2015roadrunner-lightsec`）。
- **实测核心指标**：
  - `paper_slug`: `baysal2015roadrunner-lightsec`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `RoadRunneR-64/80 & 64/128 round-trip & optimal DU=4 bitsliced S-box verified`
  - `metrics`: `{'sbox_du': 4, 'sbox_bct': 16}`

## 4. 复现注意事项与易错陷阱
- RoadRunneR (LightSec 2015) 每轮 F 函数为 3×SLK + 末层 4-bit 比特切片 S 盒，80-bit 密钥执行 10 轮、128-bit 密钥执行 12 轮，且须在第 2 层 SLK 后注入倒序轮常量 (R-r) 防滑动攻击。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper baysal2015roadrunner-lightsec
symagent repro-paper baysal2015roadrunner-lightsec --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch23.py`、`src/symagent/analysis/paper_repro_suite.py`

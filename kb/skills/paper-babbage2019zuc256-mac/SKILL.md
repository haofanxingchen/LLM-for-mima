---
name: paper-babbage2019zuc256-mac
description: "Paper reproduction playbook for Steve Babbage, ZUC Design Team (2020, babbage2019zuc256-mac) - Improved Forgery Resistance and Domain Constants Addendum for ZUC-256 MAC"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, ZUC-256, 1.2-C, babbage2019zuc256-mac]
---

# 论文复现指南：Improved Forgery Resistance and Domain Constants Addendum for ZUC-256 MAC（2020）

## 1. 论文信息与边界声明
- **论文**：Steve Babbage, ZUC Design Team, *"Improved Forgery Resistance and Domain Constants Addendum for ZUC-256 MAC"*（IACR ePrint 2020/261，2020；库内 slug `babbage2019zuc256-mac`）。
- **原始链接**：https://eprint.iacr.org/2020/261
- **关联算法**：`zuc-256`｜分类：`1.2-C`。
- **严格边界**：Verifies revised 7-bit domain constants D256 and 256-bit key sensitivity in ZUC-256.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch23.py::repro_babbage2019zuc256_mac`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper babbage2019zuc256-mac`）。
- **实测核心指标**：
  - `paper_slug`: `babbage2019zuc256-mac`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `ZUC-256 revised 7-bit D256 domain constants & key sensitivity verified`
  - `metrics`: `{'d256_count': 16}`

## 4. 复现注意事项与易错陷阱
- ZUC-256 (5G 3GPP 256-bit) 采用 32 字节密钥、184-bit IV（23 字节拆为 17B + 8×6b）及修订版 7-bit 常量表 D256（不同 MAC 标签长度对应不同 D256 常量），初始化 32 拍后须丢弃首个工作模式输出字。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper babbage2019zuc256-mac
symagent repro-paper babbage2019zuc256-mac --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch23.py`、`src/symagent/analysis/paper_repro_suite.py`

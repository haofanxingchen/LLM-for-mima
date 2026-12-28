---
name: paper-zuc256team2018spec
description: "Paper reproduction playbook for ZUC Design Team (ISCAS / CACR) (2018, zuc256team2018spec) - The ZUC-256 Stream Cipher (5G / 3GPP 256-Bit Security Specification)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, ZUC-256, ZUC, 1.2-C, zuc256team2018spec]
---

# 论文复现指南：The ZUC-256 Stream Cipher (5G / 3GPP 256-Bit Security Specification)（2018）

## 1. 论文信息与边界声明
- **论文**：ZUC Design Team (ISCAS / CACR), *"The ZUC-256 Stream Cipher (5G / 3GPP 256-Bit Security Specification)"*（3GPP SA3 / CACR Specification，2018；库内 slug `zuc256team2018spec`）。
- **原始链接**：http://www.is.cas.cn/ztzl2016/zouchongzhi/201801/W020180126529970733243.pdf
- **关联算法**：`zuc-256`, `zuc`｜分类：`1.2-C`。
- **严格边界**：Verifies ZUC-256 256-bit key + 184-bit IV LFSR/FSM keystream generation and round-trip encryption.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch23.py::repro_zuc256team2018spec`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.002s`（命令：`symagent repro-paper zuc256team2018spec`）。
- **实测核心指标**：
  - `paper_slug`: `zuc256team2018spec`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `ZUC-256 256-bit key + 184-bit IV keystream & round-trip verified`
  - `metrics`: `{'ks_prefix': 'dfca5ffc6d1ee6b6'}`

## 4. 复现注意事项与易错陷阱
- ZUC-256 (5G 3GPP 256-bit) 采用 32 字节密钥、184-bit IV（23 字节拆为 17B + 8×6b）及修订版 7-bit 常量表 D256（不同 MAC 标签长度对应不同 D256 常量），初始化 32 拍后须丢弃首个工作模式输出字。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper zuc256team2018spec
symagent repro-paper zuc256team2018spec --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch23.py`、`src/symagent/analysis/paper_repro_suite.py`

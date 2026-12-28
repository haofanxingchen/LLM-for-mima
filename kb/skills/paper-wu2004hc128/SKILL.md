---
name: paper-wu2004hc128
description: "Paper reproduction playbook for Hongjun Wu (2004, wu2004hc128) - A New Stream Cipher HC-256 and eSTREAM Finalist HC-128"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, HC128, stream-cipher-estream, wu2004hc128]
---

# 论文复现指南：A New Stream Cipher HC-256 and eSTREAM Finalist HC-128（2004）

## 1. 论文信息与边界声明
- **论文**：Hongjun Wu, *"A New Stream Cipher HC-256 and eSTREAM Finalist HC-128"*（FSE 2004 (LNCS 3017, pp. 226-244) / eSTREAM Final Portfolio，2004；库内 slug `wu2004hc128`）。
- **原始链接**：https://doi.org/10.1007/978-3-540-25937-4_15
- **关联算法**：`hc128`｜分类：`stream-cipher/estream`。
- **严格边界**：HC-128 exact verification against eSTREAM Appendix B.2 official 8-word KAT and 1024-step P/Q dynamic table entropy check.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Introduces the HC stream cipher family including eSTREAM Software Final Portfolio winner HC-128, driven by two dynamically evolving 512x32-bit secret lookup tables P and Q.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch16.py::repro_wu2004hc128`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.005s`（命令：`symagent repro-paper wu2004hc128`）。
- **实测核心指标**：
  - `estream_b2_8words_match`: `True`
  - `distinct_p_entries`: `512`
  - `distinct_q_entries`: `512`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- HC-128 维护两张 512×32-bit 动态更新表 P/Q，每 512 步切换更新表并采用不同 h1/h2 查表函数；不可遗漏初始化阶段 1024 步静音运行。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper wu2004hc128
symagent repro-paper wu2004hc128 --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch16.py`、`src/symagent/analysis/paper_repro_suite.py`

---
name: paper-maitra2016spritz-tosc
description: "Paper reproduction playbook for Subhamoy Maitra, Goutam Paul, Santanu Sarkar (2015, maitra2016spritz-tosc) - Observations on Spritz Stream Cipher State Biases and Distinguishing Complexity"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SPRITZ, RC4, stream-distinguisher, maitra2016spritz-tosc]
---

# 论文复现指南：Observations on Spritz Stream Cipher State Biases and Distinguishing Complexity（2015）

## 1. 论文信息与边界声明
- **论文**：Subhamoy Maitra, Goutam Paul, Santanu Sarkar, *"Observations on Spritz Stream Cipher State Biases and Distinguishing Complexity"*（IACR ePrint 2015/794，2015；库内 slug `maitra2016spritz-tosc`）。
- **原始链接**：https://eprint.iacr.org/2015/794
- **关联算法**：`spritz`, `rc4`｜分类：`stream-distinguisher`。
- **严格边界**：Bit-exact Spritz Hash('spam') and Hash('arcfour') Appendix E vectors.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch25.py::repro_maitra2016spritz_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper maitra2016spritz-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `maitra2016spritz-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Spritz Hash('spam') & Hash('arcfour') Appendix E vectors verified bit-exact`
  - `metrics`: `{'spam_h': 'acbba0813f300d3a', 'arcfour_h': 'ff8cf268094c87b9'}`

## 4. 复现注意事项与易错陷阱
- Spritz (Rivest-Schuldt 2014) 虽引入 Crush 排序网络与三段 Whip(512) 置乱，仍被 Banik-Isobe (FSE 2016) 检出 2^44.8 连续字节对短程偏差，仅作流密码历史演化研究。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper maitra2016spritz-tosc
symagent repro-paper maitra2016spritz-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch25.py`、`src/symagent/analysis/paper_repro_suite.py`

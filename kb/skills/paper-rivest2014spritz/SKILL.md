---
name: paper-rivest2014spritz
description: "Paper reproduction playbook for Ronald L. Rivest, Jacob C. N. Schuldt (2014, rivest2014spritz) - Spritz — A Spongy RC4-Like Stream Cipher and Hash Function"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SPRITZ, RC4, stream-sponge, rivest2014spritz]
---

# 论文复现指南：Spritz — A Spongy RC4-Like Stream Cipher and Hash Function（2014）

## 1. 论文信息与边界声明
- **论文**：Ronald L. Rivest, Jacob C. N. Schuldt, *"Spritz — A Spongy RC4-Like Stream Cipher and Hash Function"*（MIT CSAIL / CRYPTO Rump 2014，2014；库内 slug `rivest2014spritz`）。
- **原始链接**：https://people.csail.mit.edu/rivest/pubs/RS14.pdf
- **关联算法**：`spritz`, `rc4`｜分类：`stream-sponge`。
- **严格边界**：Bit-exact Rivest-Schuldt 2014 Appendix E Spritz official test vectors.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch25.py::repro_rivest2014spritz`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.002s`（命令：`symagent repro-paper rivest2014spritz`）。
- **实测核心指标**：
  - `paper_slug`: `rivest2014spritz`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Spritz Rivest-Schuldt 2014 Appendix E official keystream & hash vectors verified bit-exact`
  - `metrics`: `{'abc_ks': '779a8e01f9e9cbc0'}`

## 4. 复现注意事项与易错陷阱
- Spritz (Rivest-Schuldt 2014) 虽引入 Crush 排序网络与三段 Whip(512) 置乱，仍被 Banik-Isobe (FSE 2016) 检出 2^44.8 连续字节对短程偏差，仅作流密码历史演化研究。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper rivest2014spritz
symagent repro-paper rivest2014spritz --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch25.py`、`src/symagent/analysis/paper_repro_suite.py`

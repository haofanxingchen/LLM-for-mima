---
name: paper-kumar2014siphash128-diff
description: "Paper reproduction playbook for Ashutosh Dhar Dwivedi, Goutam Paul, Subhamoy Maitra (2014, kumar2014siphash128-diff) - Differential and Cryptanalytic Bounds of Reduced-Round SipHash and 128-Bit SipHash Finalization"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SIPHASH-128, SIPHASH, differential, kumar2014siphash128-diff]
---

# 论文复现指南：Differential and Cryptanalytic Bounds of Reduced-Round SipHash and 128-Bit SipHash Finalization（2014）

## 1. 论文信息与边界声明
- **论文**：Ashutosh Dhar Dwivedi, Goutam Paul, Subhamoy Maitra, *"Differential and Cryptanalytic Bounds of Reduced-Round SipHash and 128-Bit SipHash Finalization"*（IACR ePrint 2014/886，2014；库内 slug `kumar2014siphash128-diff`）。
- **原始链接**：https://eprint.iacr.org/2014/886
- **关联算法**：`siphash-128`, `siphash`｜分类：`differential`。
- **严格边界**：SipHash-2-4-128 1-bit input differential avalanche

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch26.py::repro_kumar2014siphash128_diff`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper kumar2014siphash128-diff`）。
- **实测核心指标**：
  - `paper_slug`: `kumar2014siphash128-diff`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `SipHash-2-4-128 1-bit input differential full-128-bit avalanche verified`
  - `metrics`: `{'hamming_distance_128': 59}`

## 4. 复现注意事项与易错陷阱
- SipHash-2-4-128 初始化必须对 v1 异或 0xEE（区别于 64-bit SipHash-2-4），并执行两次终结（v2^=0xEE 后取 h0，再 v1^=0xDD 后取 h1）方能输出正确 16 字节标签。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper kumar2014siphash128-diff
symagent repro-paper kumar2014siphash128-diff --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch26.py`、`src/symagent/analysis/paper_repro_suite.py`

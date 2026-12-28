---
name: paper-dobraunig2017siphash-dl
description: "Paper reproduction playbook for Christoph Dobraunig, Maria Eichlseder, Florian Mendel (2017, dobraunig2017siphash-dl) - Differential-Linear Cryptanalysis of Reduced-Round SipHash-2-4 and SipHash-1-3"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SIPHASH-1-3, SIPHASH, 1.1-D, dobraunig2017siphash-dl]
---

# 论文复现指南：Differential-Linear Cryptanalysis of Reduced-Round SipHash-2-4 and SipHash-1-3（2017）

## 1. 论文信息与边界声明
- **论文**：Christoph Dobraunig, Maria Eichlseder, Florian Mendel, *"Differential-Linear Cryptanalysis of Reduced-Round SipHash-2-4 and SipHash-1-3"*（IACR ePrint 2017/1003，2017；库内 slug `dobraunig2017siphash-dl`）。
- **原始链接**：https://eprint.iacr.org/2017/1003
- **关联算法**：`siphash-1-3`, `siphash`｜分类：`1.1-D`。
- **严格边界**：Measures 8-bit single-bit input differential avalanche across SipHash-1-3 64-bit output.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch22.py::repro_dobraunig2017siphash_dl`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper dobraunig2017siphash-dl`）。
- **实测核心指标**：
  - `paper_slug`: `dobraunig2017siphash-dl`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `SipHash-1-3 8-bit differential avalanche verified across 64-bit output`
  - `metrics`: `{'avg_tag_flip_64': 31.62}`

## 4. 复现注意事项与易错陷阱
- SipHash-1-3 每 8 字节消息块仅执行 1 轮压缩 SipRound、末态执行 3 轮终止 SipRound，末块高位字节须准确编码 len(msg) mod 256，输出为 64-bit 小端标签。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper dobraunig2017siphash-dl
symagent repro-paper dobraunig2017siphash-dl --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch22.py`、`src/symagent/analysis/paper_repro_suite.py`

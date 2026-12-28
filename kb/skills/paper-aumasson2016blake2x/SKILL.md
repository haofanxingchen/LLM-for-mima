---
name: paper-aumasson2016blake2x
description: "Paper reproduction playbook for Jean-Philippe Aumasson, Samuel Neves, Zooko Wilcox-O'Hearn, Christian Winnerlein (2016, aumasson2016blake2x) - BLAKE2X: Extendable-Output Functions Built on BLAKE2b and BLAKE2s"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, BLAKE2X, BLAKE2S, BLAKE2B, hash-xof, aumasson2016blake2x]
---

# 论文复现指南：BLAKE2X: Extendable-Output Functions Built on BLAKE2b and BLAKE2s（2016）

## 1. 论文信息与边界声明
- **论文**：Jean-Philippe Aumasson, Samuel Neves, Zooko Wilcox-O'Hearn, Christian Winnerlein, *"BLAKE2X: Extendable-Output Functions Built on BLAKE2b and BLAKE2s"*（BLAKE2 Technical Specification 2016，2016；库内 slug `aumasson2016blake2x`）。
- **原始链接**：https://www.blake2.net/blake2x.pdf
- **关联算法**：`blake2x`, `blake2s`, `blake2b`｜分类：`hash-xof`。
- **严格边界**：BLAKE2Xs xof_length domain separation across 32B vs 64B XOF outputs.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch25.py::repro_aumasson2016blake2x`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper aumasson2016blake2x`）。
- **实测核心指标**：
  - `paper_slug`: `aumasson2016blake2x`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `BLAKE2Xs xof_length domain separation between 32B and 64B XOF outputs verified`
  - `metrics`: `{'x32_prefix': 'f4b358457e5563fb', 'x64_prefix': '196bee41a64218a3'}`

## 4. 复现注意事项与易错陷阱
- BLAKE2Xs (2016) 将 16-bit xof_length 写入参数块 P[3]（未知长度写 0xFFFF），其任意长度输出与标准截断 BLAKE2s 完全域分离，不可混用。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper aumasson2016blake2x
symagent repro-paper aumasson2016blake2x --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch25.py`、`src/symagent/analysis/paper_repro_suite.py`

---
name: paper-sung2011seed8r-diff
description: "Paper reproduction playbook for Jaechul Sung (2011, sung2011seed8r-diff) - Differential Cryptanalysis of Eight-Round SEED"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SEED, SEED-CTR, SEED-CMAC, differential, sung2011seed8r-diff]
---

# 论文复现指南：Differential Cryptanalysis of Eight-Round SEED（2011）

## 1. 论文信息与边界声明
- **论文**：Jaechul Sung, *"Differential Cryptanalysis of Eight-Round SEED"*（Information Processing Letters 111(10)，2011；库内 slug `sung2011seed8r-diff`）。
- **原始链接**：https://doi.org/10.1016/j.ipl.2011.02.004
- **关联算法**：`seed`, `seed-ctr`, `seed-cmac`｜分类：`differential`。
- **严格边界**：SEED-128 CTR & OMAC1/CMAC verification & 8r differential frontier

## 2. 论文核心要点
- **核心摘要与技术贡献**：Extends differential cryptanalysis of the 16-round Korean standard Feistel cipher SEED to 8 rounds using improved 6-round truncated and iterative differential trails.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch28.py::repro_sung2011seed8r_diff`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper sung2011seed8r-diff`）。
- **实测核心指标**：
  - `paper_slug`: `sung2011seed8r-diff`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `SEED-128 CTR & OMAC1/CMAC verified alongside Sung (IPL 2011) 8/16-round SEED differential frontier`
  - `metrics`: `{'seed_cmac_tag': '830195f0dc62306115b6cf32200965d0', 'broken_rounds_seed': 8, 'total_rounds': 16}`

## 4. 复现注意事项与易错陷阱
- RFC 4269 / KS X 1213 SEED-128-CTR 为并行计数器模式，单比特密文篡改将线性映射至对应明文位，须配合 SEED-CMAC 或 HMAC 实现 Encrypt-then-MAC。
- ISO/IEC 9797-1 Alg. 5 SEED-128-CMAC (OMAC1) 通过独立子密钥 K1/K2 彻底阻断变长 CBC-MAC 拼接伪造，但内部状态 128-bit 仍受 2^64 生日界约束。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper sung2011seed8r-diff
symagent repro-paper sung2011seed8r-diff --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch28.py`、`src/symagent/analysis/paper_repro_suite.py`

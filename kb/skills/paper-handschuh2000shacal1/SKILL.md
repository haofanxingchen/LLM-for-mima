---
name: paper-handschuh2000shacal1
description: "Paper reproduction playbook for Helena Handschuh, David Naccache (2000, handschuh2000shacal1) - SHACAL: A 160-Bit Block Cipher Based on SHA-1 (NESSIE Submission)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SHACAL1, 1.1-K, handschuh2000shacal1]
---

# 论文复现指南：SHACAL: A 160-Bit Block Cipher Based on SHA-1 (NESSIE Submission)（2000）

## 1. 论文信息与边界声明
- **论文**：Helena Handschuh, David Naccache, *"SHACAL: A 160-Bit Block Cipher Based on SHA-1 (NESSIE Submission)"*（NESSIE First Open Workshop 2000，2000；库内 slug `handschuh2000shacal1`）。
- **原始链接**：https://www.cosic.esat.kuleuven.be/nessie/workshop/submissions/shacal.pdf
- **关联算法**：`shacal1`｜分类：`1.1-K`。
- **严格边界**：Verifies 80-step SHACAL-1 decryption roundtrip and bit-exact equivalence to SHA-1 single-block compression.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Proposes converting the invertible 80-step SHA-1 compression function into a 160-bit block, 512-bit key block cipher SHACAL-1.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch21.py::repro_handschuh2000shacal1`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper handschuh2000shacal1`）。
- **实测核心指标**：
  - `roundtrip_ok`: `True`
  - `sha1_compression_identity`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- SHACAL-1 (NESSIE) 直接复用无前馈的 80 步 SHA-1 压缩函数，其纯 GF(2) 线性密钥扩展导致相关密钥矩形攻击可达 70/80 步，而单密钥安全界停留在 49/80 步。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper handschuh2000shacal1
symagent repro-paper handschuh2000shacal1 --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch21.py`、`src/symagent/analysis/paper_repro_suite.py`

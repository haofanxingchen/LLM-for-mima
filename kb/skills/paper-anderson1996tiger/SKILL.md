---
name: paper-anderson1996tiger
description: "Paper reproduction playbook for Ross Anderson, Eli Biham (1996, anderson1996tiger) - Tiger: A Fast New Hash Function"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, TIGER, hash-function-classic, anderson1996tiger]
---

# 论文复现指南：Tiger: A Fast New Hash Function（1996）

## 1. 论文信息与边界声明
- **论文**：Ross Anderson, Eli Biham, *"Tiger: A Fast New Hash Function"*（FSE 1996 (LNCS 1039, pp. 89-97)，1996；库内 slug `anderson1996tiger`）。
- **原始链接**：https://doi.org/10.1007/3-540-60865-6_46
- **关联算法**：`tiger`｜分类：`hash-function/classic`。
- **严格边界**：Tiger-192 exact verification of Anderson-Biham 5-pass S-box generation (T1[0]) and official empty-string & 'abc' 192-bit KATs.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Introduces the 64-bit-native 192-bit cryptographic hash function Tiger (3 passes x 8 rounds = 24 rounds) along with its 5-pass self-bootstrapped 4x256 64-bit S-box generation algorithm.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch16.py::repro_anderson1996tiger`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper anderson1996tiger`）。
- **实测核心指标**：
  - `t1_0_matches_official_sboxes_c`: `True`
  - `tiger_empty_match`: `True`
  - `tiger_abc_match`: `True`
  - `tiger2_pad_separated`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- Tiger-192 采用 64 位小端字、4 张 256×64-bit S 盒与 3 遍（每遍 8 轮，乘数 5/7/9）结构，轮间密钥调度与前馈加减异或组合易写错符号。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper anderson1996tiger
symagent repro-paper anderson1996tiger --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch16.py`、`src/symagent/analysis/paper_repro_suite.py`

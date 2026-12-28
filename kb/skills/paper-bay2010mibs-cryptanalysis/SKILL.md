---
name: paper-bay2010mibs-cryptanalysis
description: "Paper reproduction playbook for Aslı Bay, Jérémy Nakahara Jr., Serge Vaudenay (2010, bay2010mibs-cryptanalysis) - Differential, Linear, and Impossible-Differential Cryptanalysis of Reduced-Round MIBS"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, MIBS, 1.1-B, bay2010mibs-cryptanalysis]
---

# 论文复现指南：Differential, Linear, and Impossible-Differential Cryptanalysis of Reduced-Round MIBS（2010）

## 1. 论文信息与边界声明
- **论文**：Aslı Bay, Jérémy Nakahara Jr., Serge Vaudenay, *"Differential, Linear, and Impossible-Differential Cryptanalysis of Reduced-Round MIBS"*（INDOCRYPT 2010 / ePrint 2010/456，2010；库内 slug `bay2010mibs-cryptanalysis`）。
- **原始链接**：https://eprint.iacr.org/2010/456
- **关联算法**：`mibs`｜分类：`1.1-B`。
- **严格边界**：Verifies MIBS 8-nibble linear mixing layer single-nibble diffusion lower bound (>=5 total active nibbles).

## 2. 论文核心要点
- **核心摘要与技术贡献**：Presents linear (18/32 rounds), differential (14/32 rounds), and impossible-differential (12/32 rounds) key-recovery attacks on MIBS-64/80.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch21.py::repro_bay2010mibs_cryptanalysis`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper bay2010mibs-cryptanalysis`）。
- **实测核心指标**：
  - `single_nibble_min_branch_weight`: `6`
  - `meets_bn4_lower_check`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- MIBS-64/80 (CANS 2009) 虽采用最优 4-bit S 盒与 8 半字节 BN=4 混合层，但 64-bit 分组受生日界限制且单密钥线性分析可达 18/32 轮，复现须严格区分 80-bit（右旋 19 位）与 64-bit（右旋 15 位）密钥调度。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper bay2010mibs-cryptanalysis
symagent repro-paper bay2010mibs-cryptanalysis --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch21.py`、`src/symagent/analysis/paper_repro_suite.py`

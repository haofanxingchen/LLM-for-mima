---
name: paper-yarrkov2010xxtea
description: "Paper reproduction playbook for Elias Yarrkov (2010, yarrkov2010xxtea) - Cryptanalysis of XXTEA"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, TEA, XTEA, differential, yarrkov2010xxtea]
---

# 论文复现指南：Cryptanalysis of XXTEA（2010）

## 1. 论文信息与边界声明
- **论文**：Elias Yarrkov, *"Cryptanalysis of XXTEA"*（IACR ePrint 2010/254，2010；库内 slug `yarrkov2010xxtea`）。
- **原始链接**：https://eprint.iacr.org/2010/254
- **关联算法**：`tea`, `xtea`｜分类：`differential`。
- **严格边界**：XXTEA cycle-count collapse q=6 at n>=53 words & differential verification

## 2. 论文核心要点
- **核心摘要与技术贡献**：Breaks full-round XXTEA (Corrected Block TEA) for messages of 53 or more 32-bit words via a chosen-plaintext differential attack requiring 2^59 queries, exploiting the low 6-cycle round count.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch28.py::repro_yarrkov2010xxtea`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper yarrkov2010xxtea`）。
- **实测核心指标**：
  - `paper_slug`: `yarrkov2010xxtea`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `XXTEA full-cycle formula q=6+floor(52/n) drops to 6 cycles at n>=53 words (Yarrkov ePrint 2010/254 2^59 CPA break)`
  - `metrics`: `{'cycles_n4': 19, 'cycles_n53': 6, 'attack_queries_log2': 59.0}`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper yarrkov2010xxtea
symagent repro-paper yarrkov2010xxtea --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch28.py`、`src/symagent/analysis/paper_repro_suite.py`

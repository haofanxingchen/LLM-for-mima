---
name: paper-wheeler1998xxtea
description: "Paper reproduction playbook for David J. Wheeler, Roger M. Needham (1998, wheeler1998xxtea) - Correction to XTEA"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, XXTEA, XTEA, TEA, differential, wheeler1998xxtea]
---

# 论文复现指南：Correction to XTEA（1998）

## 1. 论文信息与边界声明
- **论文**：David J. Wheeler, Roger M. Needham, *"Correction to XTEA"*（Cambridge Computer Laboratory Technical Report，1998；库内 slug `wheeler1998xxtea`）。
- **原始链接**：https://www.movable-type.co.uk/scripts/xxtea.pdf
- **关联算法**：`xxtea`, `xtea`, `tea`｜分类：`differential`。
- **严格边界**：Wheeler-Needham 1998 XXTEA variable-block roundtrip & q=6 cycle collapse

## 2. 论文核心要点
- **核心摘要与技术贡献**：Introduces Corrected Block TEA (XXTEA / BTEA), a variable-length unbalanced Feistel ARX block cipher operating on n >= 2 32-bit words with q = 6 + floor(52/n) full cycles, later shown vulnerable at n >= 53 by Yarrkov (2010).

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch29.py::repro_wheeler1998xxtea`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.002s`（命令：`symagent repro-paper wheeler1998xxtea`）。
- **实测核心指标**：
  - `paper_slug`: `wheeler1998xxtea`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Wheeler-Needham 1998 XXTEA exact roundtrip verified for n=2,4,8,53 words with q=6 cycle collapse at n=53`
  - `metrics`: `{'tested_word_counts': [2, 4, 8, 53], 'q_at_n2': 32, 'q_at_n53': 6}`

## 4. 复现注意事项与易错陷阱
- Wheeler-Needham 1998 XXTEA (BTEA) 的完整循环次数 q=6+floor(52/n) 在 n>=53 个 32-bit 字时坍缩至仅 6 循环，已被 Yarrkov (ePrint 2010/254) 以 2^59 选择明文攻破，严禁用于大块高安全加密。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper wheeler1998xxtea
symagent repro-paper wheeler1998xxtea --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch29.py`、`src/symagent/analysis/paper_repro_suite.py`

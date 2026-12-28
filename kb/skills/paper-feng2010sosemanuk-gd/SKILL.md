---
name: paper-feng2010sosemanuk-gd
description: "Paper reproduction playbook for Xiutao Feng, Jun Liu, Zhaocun Zhou, Chuankun Wu, Dengguo Feng (2010, feng2010sosemanuk-gd) - Improved Guess-and-Determine Attacks on SOSEMANUK"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SOSEMANUK, stream-cipher-guess-and-determine, feng2010sosemanuk-gd]
---

# 论文复现指南：Improved Guess-and-Determine Attacks on SOSEMANUK（2010）

## 1. 论文信息与边界声明
- **论文**：Xiutao Feng, Jun Liu, Zhaocun Zhou, Chuankun Wu, Dengguo Feng, *"Improved Guess-and-Determine Attacks on SOSEMANUK"*（FSE 2010 (LNCS 6147, pp. 308-323)，2010；库内 slug `feng2010sosemanuk-gd`）。
- **原始链接**：https://doi.org/10.1007/978-3-642-13858-4_18
- **关联算法**：`sosemanuk`｜分类：`stream-cipher/guess-and-determine`。
- **严格边界**：Verification of SOSEMANUK FSM Trans(z) mod-2^32 bijection and Serpent S2 bitslice invertibility underlying FSE 2010 guess-and-determine equations.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Presents byte-oriented guess-and-determine state-recovery attacks on SOSEMANUK reaching time complexity ~2^176 (below 256-bit key space while preserving the 128-bit security claim of standard SOSEMANUK).

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch16.py::repro_feng2010sosemanuk_gd`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper feng2010sosemanuk-gd`）。
- **实测核心指标**：
  - `fsm_trans_bijection_ok`: `True`
  - `s2_bitslice_invertible_ok`: `True`
  - `m_const_mod_2_32_inv_hex`: `0x1359aab7`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- SOSEMANUK 结合 Serpent-24 密钥初始化、10 级 GF(2^32) LFSR 与 2 寄存器 FSM，并通过 Serpent S2 比特切片输出 4×32-bit 密钥流块。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper feng2010sosemanuk-gd
symagent repro-paper feng2010sosemanuk-gd --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch16.py`、`src/symagent/analysis/paper_repro_suite.py`

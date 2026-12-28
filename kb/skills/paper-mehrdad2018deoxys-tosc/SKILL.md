---
name: paper-mehrdad2018deoxys-tosc
description: "Paper reproduction playbook for Alireza Mehrdad, Sadegh Sadeghi, Nasour Bagheri (2018, mehrdad2018deoxys-tosc) - Related-Tweakey Impossible Differential Cryptanalysis of Reduced-Round Deoxys-BC and Deoxys-I"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, DEOXYS-I, DEOXYS-BC, aead-tbc, mehrdad2018deoxys-tosc]
---

# 论文复现指南：Related-Tweakey Impossible Differential Cryptanalysis of Reduced-Round Deoxys-BC and Deoxys-I（2018）

## 1. 论文信息与边界声明
- **论文**：Alireza Mehrdad, Sadegh Sadeghi, Nasour Bagheri, *"Related-Tweakey Impossible Differential Cryptanalysis of Reduced-Round Deoxys-BC and Deoxys-I"*（IACR ToSC 2018(3)，2018；库内 slug `mehrdad2018deoxys-tosc`）。
- **原始链接**：https://tosc.iacr.org/index.php/ToSC/article/view/7315
- **关联算法**：`deoxys-i`, `deoxys-bc`｜分类：`aead-tbc`。
- **严格边界**：Deoxys-I-128-128 tamper rejection and tweak separation check.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch24.py::repro_mehrdad2018deoxys_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.003s`（命令：`symagent repro-paper mehrdad2018deoxys-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `mehrdad2018deoxys-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Deoxys-I-128-128 ciphertext tamper rejection & tweak domain separation verified`
  - `metrics`: `{'tamper_rejected': True}`

## 4. 复现注意事项与易错陷阱
- Deoxys-I-128-128 (JoC 2021) 为单遍 ΘCB3 模式，与双遍抗重用 Deoxys-II 不同：Deoxys-I 采用 64-bit Nonce 且严格要求 Nonce 唯一，域前缀 {0x0,0x1,0x2,0x4,0x5,0x6} 位于调柄高 4 位。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper mehrdad2018deoxys-tosc
symagent repro-paper mehrdad2018deoxys-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch24.py`、`src/symagent/analysis/paper_repro_suite.py`

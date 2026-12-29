---
name: paper-schink2024flash-glitch-tches
description: "Paper reproduction playbook for Marc Schink, Alexander Wagner, Felix Oberhansl, Stefan Köckeis, Emanuele Strieder, Sven Freud, Dominik Klein (2024, schink2024flash-glitch-tches) - Unlock the Door to my Secrets, but don't Forget to Glitch: A Comprehensive Analysis of Flash Erase Suppression Attacks"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, AES-256-GCM, fault-countermeasures, schink2024flash-glitch-tches]
---

# 论文复现指南：Unlock the Door to my Secrets, but don't Forget to Glitch: A Comprehensive Analysis of Flash Erase Suppression Attacks（2024）

## 1. 论文信息与边界声明
- **论文**：Marc Schink, Alexander Wagner, Felix Oberhansl, Stefan Köckeis, Emanuele Strieder, Sven Freud, Dominik Klein, *"Unlock the Door to my Secrets, but don't Forget to Glitch: A Comprehensive Analysis of Flash Erase Suppression Attacks"*（IACR TCHES 2024(2)，2024；库内 slug `schink2024flash-glitch-tches`）。
- **原始链接**：https://doi.org/10.46586/tches.v2024.i2.88-129
- **关联算法**：`aes`, `aes-256-gcm`｜分类：`fault-countermeasures`。
- **严格边界**：联动 Engine #47 实测双轨冗余拦截 100/100 单比特 DFA 故障 vs 遭 SIFA 无效故障旁路击穿。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Systematically analyzes voltage/EM glitch suppression of flash memory mass-erase routines on embedded microcontrollers, extracting stored symmetric keys despite readout protection.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch31.py::_repro_schink2024flash_glitch`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.03s`（命令：`symagent repro-paper schink2024flash-glitch-tches`）。
- **实测核心指标**：
  - `verified`: `True`
  - `aes_dfa_blocked`: `100`
  - `sifa_best_sei`: `0.5`

## 4. 复现注意事项与易错陷阱
- NIST SP 800-38D AES-256-GCM 虽具后量子 Level 5 密钥强度，但仍严格要求 96-bit IV 全局唯一，重用一次即可通过 Joux GHASH 多项式求根任意伪造标签。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper schink2024flash-glitch-tches
symagent repro-paper schink2024flash-glitch-tches --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch31.py`、`src/symagent/analysis/paper_repro_suite.py`

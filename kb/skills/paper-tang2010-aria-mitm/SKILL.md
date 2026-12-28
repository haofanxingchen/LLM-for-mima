---
name: paper-tang2010-aria-mitm
description: "Paper reproduction playbook for Xuehai Tang, Bing Sun, Ruilin Li, Chao Li (2010, tang2010aria-mitm) - A Meet-in-the-Middle Attack on ARIA"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, ARIA, 1.1-E, tang2010aria-mitm]
---

# 论文复现指南：A Meet-in-the-Middle Attack on ARIA（2010）

## 1. 论文信息与边界声明
- **论文**：Xuehai Tang, Bing Sun, Ruilin Li, Chao Li, *"A Meet-in-the-Middle Attack on ARIA"*（IACR Cryptology ePrint Archive 2010/168，2010；库内 slug `tang2010aria-mitm`）。
- **原始链接**：https://eprint.iacr.org/2010/168
- **关联算法**：`aria`｜分类：`1.1/E`。
- **严格边界**：严格边界：验证 ARIA-128 与 ARIA-256 参考实现双向一致性，不含 7/8 轮 2^185/2^251 完整 MitM 密钥恢复。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Constructs 3- and 4-round ARIA distinguishing properties and mounts single-key meet-in-the-middle attacks on 6-round ARIA-128, 7-round ARIA-192 (D=2^120, T=2^185.3), and 8-round ARIA-256 (D=2^56, T=2^251.6).

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch14.py::_repro_520_tang2010_aria_mitm`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.002s`（命令：`symagent repro-paper tang2010aria-mitm`）。
- **实测核心指标**：
  - `aria128_roundtrip_ok`: `True`
  - `aria256_roundtrip_ok`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper tang2010aria-mitm
symagent repro-paper tang2010aria-mitm --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch14.py`、`src/symagent/analysis/paper_repro_suite.py`

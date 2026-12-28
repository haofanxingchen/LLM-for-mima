---
name: paper-bernstein2008xsalsa20
description: "Paper reproduction playbook for Daniel J. Bernstein (2008, bernstein2008xsalsa20) - Extending the Salsa20 Nonce (HSalsa20 and XSalsa20)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, XSALSA20, SALSA20, stream-arx, bernstein2008xsalsa20]
---

# 论文复现指南：Extending the Salsa20 Nonce (HSalsa20 and XSalsa20)（2008）

## 1. 论文信息与边界声明
- **论文**：Daniel J. Bernstein, *"Extending the Salsa20 Nonce (HSalsa20 and XSalsa20)"*（NaCl Technical Report 2008 / 2011，2008；库内 slug `bernstein2008xsalsa20`）。
- **原始链接**：https://cr.yp.to/snuffle/xsalsa-20110204.pdf
- **关联算法**：`xsalsa20`, `salsa20`｜分类：`stream-arx`。
- **严格边界**：Exact NaCl/ECRYPT XSalsa20 139-byte official KAT verification.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch24.py::repro_bernstein2008xsalsa20`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper bernstein2008xsalsa20`）。
- **实测核心指标**：
  - `paper_slug`: `bernstein2008xsalsa20`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `NaCl/ECRYPT XSalsa20 139-byte official KAT & HSalsa20 subkey verified bit-exact`
  - `metrics`: `{'prefix': 'eea6a7251c1e7291', 'suffix': '231f0080'}`

## 4. 复现注意事项与易错陷阱
- XSalsa20 (NaCl / Bernstein 2008) 的 HSalsa20 提取的是位置 (0,5,10,15,6,7,8,9) 而非 HChaCha20 的 (0..3,12..15)，且 Salsa20 核心使用 (7,9,13,18) 旋转量与列优先 QR。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper bernstein2008xsalsa20
symagent repro-paper bernstein2008xsalsa20 --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch24.py`、`src/symagent/analysis/paper_repro_suite.py`

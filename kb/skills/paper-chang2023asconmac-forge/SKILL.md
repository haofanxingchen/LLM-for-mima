---
name: paper-chang2023asconmac-forge
description: "Paper reproduction playbook for Donghoon Chang, Mohona Ghosh, Kishan Chand Gupta (2023, chang2023asconmac-forge) - Reduced-Round Cube and Forgery Security Bounds for Ascon-Mac and Ascon-Prf"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, ASCON-MAC, ASCON, mac-sponge, chang2023asconmac-forge]
---

# 论文复现指南：Reduced-Round Cube and Forgery Security Bounds for Ascon-Mac and Ascon-Prf（2023）

## 1. 论文信息与边界声明
- **论文**：Donghoon Chang, Mohona Ghosh, Kishan Chand Gupta, *"Reduced-Round Cube and Forgery Security Bounds for Ascon-Mac and Ascon-Prf"*（IACR ePrint 2023/1258，2023；库内 slug `chang2023asconmac-forge`）。
- **原始链接**：https://eprint.iacr.org/2023/1258
- **关联算法**：`ascon-mac`, `ascon`｜分类：`mac-sponge`。
- **严格边界**：12-round Ascon-Mac 1-bit input avalanche verification.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch24.py::repro_chang2023asconmac_forge`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper chang2023asconmac-forge`）。
- **实测核心指标**：
  - `paper_slug`: `chang2023asconmac-forge`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Ascon-Mac 12-round sponge 1-bit input avalanche across 128-bit tag verified`
  - `metrics`: `{'hd_128': 67}`

## 4. 复现注意事项与易错陷阱
- Ascon-Mac (CT-RSA 2024) 吸收速率为 256-bit (32B) 且 IV=0x80808c0000000080（与 Ascon-AEAD 的 64/128-bit 速率及 Ascon-Prf 的 IV 不同），末块吸收后须翻转域分离位 st[4]^=1 再挤出标签。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper chang2023asconmac-forge
symagent repro-paper chang2023asconmac-forge --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch24.py`、`src/symagent/analysis/paper_repro_suite.py`
